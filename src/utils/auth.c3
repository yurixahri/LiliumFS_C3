module liliumfs::auth;

import std::thread;
import std::collections::list;
import std::time;
import ext::aio;
import ext::aio::http;
import liliumfs::config;
import liliumfs::bcrypt;

struct Session {
    String id;
    String username;
    long init_time_sec;
}

List{Session} sessions;
thread::Mutex sessions_mutex;
bool sessions_initialized = false;

fn void init_sessions() {
    if (sessions_initialized) return;
    sessions_mutex.init()!!;
    sessions.init(mem);
    sessions_initialized = true;
}

fn long now_unix_sec() @inline {
    return (long)((long)time::now() / 1_000_000);
}

// Safe to call from worker threads: locks config ONLY long enough to copy encryption_key
fn String hash_with_config_key(String password, Allocator alloc = mem) {
    String key = config::get_encryption_key_copy(mem);
    defer if (key.len > 0) mem::free(key.ptr);
    return bcrypt::hash_password(password, key, alloc);
}

fn String generate_session_id(String username, Allocator alloc = mem) {
    sessions_mutex.lock();
    foreach (&s : sessions) {
        if (s.username == username) {
            String existing = s.id.copy(alloc);
            sessions_mutex.unlock();
            return existing;
        }
    }
    sessions_mutex.unlock();

    String token = bcrypt::generate_hex_token(32, mem);

    sessions_mutex.lock();
    defer sessions_mutex.unlock();

    foreach (&s : sessions) {
        if (s.username == username) {
            mem::free(token.ptr);
            return s.id.copy(alloc);
        }
    }

    Session s = {
        .id = token,
        .username = username.copy(mem),
        .init_time_sec = now_unix_sec(),
    };
    sessions.push(s);
    return token.copy(alloc);
}

fn void remove_session(String id) {
    sessions_mutex.lock();
    defer sessions_mutex.unlock();

    for (sz i = 0; i < sessions.len(); ) {
        if (sessions[i].id == id) {
            mem::free(sessions[i].id.ptr);
            mem::free(sessions[i].username.ptr);
            sessions.remove_at(i);
        } else {
            i++;
        }
    }
}

fn void remove_user_sessions(String username) {
    sessions_mutex.lock();
    defer sessions_mutex.unlock();

    for (sz i = 0; i < sessions.len(); ) {
        if (sessions[i].username == username) {
            mem::free(sessions[i].id.ptr);
            mem::free(sessions[i].username.ptr);
            sessions.remove_at(i);
        } else {
            i++;
        }
    }
}

fn bool is_auth_valid_id(String id) {
    if (id.len == 0) return false;
    sessions_mutex.lock();
    defer sessions_mutex.unlock();

    foreach (&s : sessions) {
        if (s.id == id) return true;
    }
    return false;
}

fn String get_session_username(String id, Allocator alloc = tmem) {
    if (id.len == 0) return "";
    sessions_mutex.lock();
    defer sessions_mutex.unlock();

    foreach (&s : sessions) {
        if (s.id == id) return s.username.copy(alloc);
    }
    return "";
}

fn bool is_credentials_valid(String username, String hashed_password) {
    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    foreach (&a : config::config.accounts) {
        if (a.username == username && a.password == hashed_password) {
            return true;
        }
    }
    return false;
}

fn bool is_admin_id(String id) {
    String username = get_session_username(id, tmem);
    if (username.len == 0) return false;

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    foreach (&a : config::config.accounts) {
        if (a.username == username && a.is_admin) return true;
    }
    return false;
}

fn String get_auth_cookie(http::Ctx* c) {
    if (try val = c.cookie("sessionId")) {
        return val;
    }
    return "";
}

fn String get_request_username(http::Ctx* c) {
    String id = get_auth_cookie(c);
    if (id.len > 0 && is_auth_valid_id(id)) {
        return get_session_username(id, tmem);
    }
    return "";
}

fn bool is_loopback_ip(String ip) {
    return ip == "127.0.0.1" || ip == "::1" || ip == "::ffff:127.0.0.1" || ip == "localhost";
}

fn bool is_direct_localhost(http::Ctx* c) {
    String remote = c.req != null ? c.req.remote_ip : "";
    if (!is_loopback_ip(remote)) return false;

    if (@ok(c.req_header("X-Forwarded-For"))) return false;
    if (@ok(c.req_header("X-Real-IP"))) return false;
    if (@ok(c.req_header("Forwarded"))) return false;
    if (@ok(c.req_header("X-Forwarded-Host"))) return false;
    if (@ok(c.req_header("X-Forwarded-Proto"))) return false;

    String host = (c.req_header("Host") ?? "").trim();
    if (host.starts_with("[")) {
        if (try close_idx = host.index_of_char(']')) {
            host = host[0:close_idx + 1];
        } else {
            return false;
        }
    } else {
        if (try colon_idx = host.index_of_char(':')) {
            host = host[0:colon_idx];
        }
    }

    String lower = host.to_lower_tcopy();
    return lower == "localhost" || lower == "127.0.0.1" || lower == "[::1]";
}

fn bool is_authorized(http::Ctx* c) {
    String id = get_auth_cookie(c);
    if (id.len == 0) return false;
    return is_auth_valid_id(id) && is_admin_id(id);
}

fn bool can_access_admin(http::Ctx* c) {
    return is_direct_localhost(c) || is_authorized(c);
}

fn String make_set_auth_cookie(String session_id) {
    // 3 days = 259200 seconds
    return string::tformat("sessionId=%s; Path=/; Max-Age=259200; HttpOnly", session_id);
}

fn String make_clear_auth_cookie() {
    return "sessionId=; Path=/; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT; HttpOnly";
}

fn void? session_cleanup_task(void* arg) {
    const long EXPIRE_SEC = 3 * 24 * 60 * 60;
    while (true) {
        aio::sleep(3600_000_000)!; // 1 hour
        long now = now_unix_sec();
        sessions_mutex.lock();
        for (sz i = 0; i < sessions.len(); ) {
            if (now - sessions[i].init_time_sec >= EXPIRE_SEC) {
                mem::free(sessions[i].id.ptr);
                mem::free(sessions[i].username.ptr);
                sessions.remove_at(i);
            } else {
                i++;
            }
        }
        sessions_mutex.unlock();
    }
}
