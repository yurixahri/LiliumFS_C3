module liliumfs::accounts;

import std::core::dstring;
import ext::encoding::json;
import ext::aio;
import ext::aio::http;
import liliumfs::types;
import liliumfs::config;
import liliumfs::auth;
import liliumfs::fs_utils;
import liliumfs::sources;

struct HashJob @local {
    String password;
    String hashed;
}

fn void* hash_worker(void* v_arg) @local {
    HashJob* job = (HashJob*)v_arg;
    job.hashed = auth::hash_with_config_key(job.password, mem);
    return v_arg;
}

fn http::Response*? handle_get_accounts(http::Ctx* c) {
    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    DString out;
    out.init(tmem, 256);
    out.append_char('[');
    foreach (i, &a : config::config.accounts) {
        if (i > 0) out.append_char(',');
        a.append_client_json(&out);
    }
    out.append_char(']');
    return c.json(out.str_view())!;
}

fn http::Response*? handle_add_account(http::Ctx* c) {
    if (!sources::has_json_content_type(c)) return sources::send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return sources::send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return sources::send_status(c, 400, "Expected JSON object")!;

    String username = body.get_string("username") ?? "";
    String password = body.get_string("password") ?? "";

    if (!fs_utils::is_valid_username(username)) {
        return sources::send_status(c, 400, "Invalid username, username should be more than 2 characters and can only contains character, number and underscore")!;
    }
    if (!fs_utils::is_valid_password(password)) {
        return sources::send_status(c, 400, "Invalid password, password should be more than 5 characters and can only contains ASCII character")!;
    }

    // Run slow bcrypt on background thread pool WITHOUT holding config mutex!
    HashJob job = { .password = password, .hashed = "" };
    aio::run_in_executor(&hash_worker, &job)!;
    if (job.hashed.len == 0) return sources::send_status(c, 500, "Hashing failed")!;

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    foreach (&a : config::config.accounts) {
        if (a.username == username) {
            mem::free(job.hashed.ptr);
            return sources::send_status(c, 400, "Username already exists")!;
        }
    }

    Account_t acc = {
        .username = username.copy(mem),
        .password = job.hashed,
        .is_admin = (config::config.accounts.len() == 0),
    };
    config::config.accounts.push(acc);
    config::write_config_locked();

    return sources::send_status(c, 200)!;
}

fn http::Response*? handle_change_account(http::Ctx* c) {
    if (!sources::has_json_content_type(c)) return sources::send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return sources::send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return sources::send_status(c, 400, "Expected JSON object")!;

    String username = body.get_string("username") ?? "";
    String password = body.get_string("password") ?? "";
    bool is_admin = body.get_bool("is_admin") ?? false;

    String hashed = "";
    if (password.len > 0) {
        if (!fs_utils::is_valid_password(password)) {
            return sources::send_status(c, 400, "Invalid password, password should be more than 5 characters and can only contains ASCII character")!;
        }
        HashJob job = { .password = password, .hashed = "" };
        aio::run_in_executor(&hash_worker, &job)!;
        hashed = job.hashed;
    }

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    foreach (&a : config::config.accounts) {
        if (a.username == username) {
            bool revoke = (hashed.len > 0) || (a.is_admin && !is_admin);
            if (hashed.len > 0) {
                if (a.password.len > 0) mem::free(a.password.ptr);
                a.password = hashed;
            }
            a.is_admin = is_admin;
            config::write_config_locked();
            if (revoke) {
                auth::remove_user_sessions(username);
            }
            return sources::send_status(c, 200)!;
        }
    }

    if (hashed.len > 0) mem::free(hashed.ptr);
    return sources::send_status(c, 400, "Unknown error")!;
}

fn http::Response*? handle_delete_account(http::Ctx* c) {
    if (!sources::has_json_content_type(c)) return sources::send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return sources::send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return sources::send_status(c, 400, "Expected JSON object")!;

    String username = body.get_string("username") ?? "";

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    for (sz i = 0; i < config::config.accounts.len(); ) {
        if (config::config.accounts[i].username == username) {
            config::config.accounts[i].free();
            config::config.accounts.remove_at(i);
        } else {
            i++;
        }
    }

    foreach (&d : config::config.dirs) {
        sources::remove_account_access_source(username, &d.can_see);
        sources::remove_account_access_source(username, &d.can_download);
        sources::remove_account_access_source(username, &d.can_upload);
        sources::remove_account_access_source(username, &d.can_delete);
    }
    foreach (&f : config::config.files) {
        sources::remove_account_access_source(username, &f.can_see);
        sources::remove_account_access_source(username, &f.can_download);
    }
    foreach (&vd : config::config.vds) {
        sources::remove_account_access_source(username, &vd.can_see);
        sources::remove_account_access_source(username, &vd.can_download);
        foreach (&d : vd.dirs) {
            sources::remove_account_access_source(username, &d.can_see);
            sources::remove_account_access_source(username, &d.can_download);
            sources::remove_account_access_source(username, &d.can_upload);
            sources::remove_account_access_source(username, &d.can_delete);
        }
        foreach (&f : vd.files) {
            sources::remove_account_access_source(username, &f.can_see);
            sources::remove_account_access_source(username, &f.can_download);
        }
    }

    config::write_config_locked();
    auth::remove_user_sessions(username);
    return sources::send_status(c, 200)!;
}
