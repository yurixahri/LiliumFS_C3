module liliumfs::monitor;

import std::thread;
import std::collections::list;
import std::core::dstring;
import std::time;
import ext::aio;
import ext::aio::http;
import liliumfs::types;
import liliumfs::fs_utils;

const char WS_SEND             = 0;
const char WS_UPLOAD_START     = 1;
const char WS_UPLOAD_COMPLETED = 2;
const char WS_UPLOAD_ERROR     = 3;
const char WS_DASHBOARD_INIT   = 4;
const char WS_ACTION_LOG       = 5;
const char WS_TRANSFERS_UPDATE = 6;
const char WS_CLEAR_LOGS       = 7;

const sz MAX_LOGS = 200;

struct ActionLogEntry {
    ulong id;
    String time;
    String action;
    String user;
    String ip;
    String detail;
}

fn void ActionLogEntry.free(&self) {
    if (self.time.len > 0) mem::free(self.time.ptr);
    if (self.action.len > 0) mem::free(self.action.ptr);
    if (self.user.len > 0) mem::free(self.user.ptr);
    if (self.ip.len > 0) mem::free(self.ip.ptr);
    if (self.detail.len > 0) mem::free(self.detail.ptr);
    *self = {};
}

fn void ActionLogEntry.append_json(&self, DString* out) {
    out.appendf(`{"id":%d,"time":`, self.id);
    types::json_append_escaped(out, self.time);
    out.append(`,"action":`);
    types::json_append_escaped(out, self.action);
    out.append(`,"user":`);
    types::json_append_escaped(out, self.user);
    out.append(`,"ip":`);
    types::json_append_escaped(out, self.ip);
    out.append(`,"detail":`);
    types::json_append_escaped(out, self.detail);
    out.append_char('}');
}

struct TransferEntry {
    ulong id;
    String type; // "download", "upload", "tar"
    String name;
    String ip;
    String user;
    long total_bytes;
    long transferred_bytes;
    long last_sample_bytes;
    long last_sample_ms;
    double speed_bps;
}

fn void TransferEntry.free(&self) {
    if (self.type.len > 0) mem::free(self.type.ptr);
    if (self.name.len > 0) mem::free(self.name.ptr);
    if (self.ip.len > 0) mem::free(self.ip.ptr);
    if (self.user.len > 0) mem::free(self.user.ptr);
    *self = {};
}

fn void TransferEntry.append_json(&self, DString* out) {
    out.appendf(`{"id":%d,"type":`, self.id);
    types::json_append_escaped(out, self.type);
    out.append(`,"name":`);
    types::json_append_escaped(out, self.name);
    out.append(`,"ip":`);
    types::json_append_escaped(out, self.ip);
    out.append(`,"user":`);
    types::json_append_escaped(out, self.user);
    out.appendf(`,"total":%d,"transferred":%d,"speed":%.2f}`, self.total_bytes, self.transferred_bytes, self.speed_bps);
}

thread::Mutex mon_mutex;
List{ActionLogEntry} logs;
List{TransferEntry} transfers;
List{http::WebSocketConnection*} admin_sockets; // event-loop thread only
ulong next_log_id = 0;
ulong next_transfer_id = 0;
bool mon_initialized = false;

fn void init_monitor() {
    if (mon_initialized) return;
    mon_mutex.init()!!;
    logs.init(mem);
    transfers.init(mem);
    admin_sockets.init(mem);
    mon_initialized = true;
}

fn long now_ms() @inline {
    return (long)((long)time::now() / 1_000);
}

fn String get_client_ip(http::Ctx* c, Allocator alloc = tmem) {
    if (try xff = c.req_header("X-Forwarded-For")) {
        String first = xff;
        if (try comma = xff.index_of_char(',')) first = xff[0:comma];
        first = first.trim();
        if (first.len > 0) return first.copy(alloc);
    }
    if (try xri = c.req_header("X-Real-IP")) {
        String ip = xri.trim();
        if (ip.len > 0) return ip.copy(alloc);
    }
    String remote = c.req != null ? c.req.remote_ip : "";
    if (remote.starts_with("::ffff:")) remote = remote[7..];
    return remote.copy(alloc);
}

fn void broadcast_raw_json(String text) {
    if (admin_sockets.len() == 0) return;
    for (sz i = 0; i < admin_sockets.len(); ) {
        http::WebSocketConnection* ws = admin_sockets[i];
        if (ws == null || !ws.is_open()) {
            admin_sockets.remove_at(i);
            continue;
        }
        if (catch ws.send_text(text)) {
            admin_sockets.remove_at(i);
            continue;
        }
        i++;
    }
}

fn void append_transfers_json_locked(DString* out, bool sample_speed) @local {
    long t_ms = now_ms();
    out.append_char('[');
    foreach (i, &tr : transfers) {
        if (sample_speed) {
            long elapsed = t_ms - tr.last_sample_ms;
            if (elapsed > 0) {
                long delta = tr.transferred_bytes - tr.last_sample_bytes;
                tr.speed_bps = ((double)delta * 1000.0) / (double)elapsed;
                tr.last_sample_bytes = tr.transferred_bytes;
                tr.last_sample_ms = t_ms;
            }
        }
        if (i > 0) out.append_char(',');
        tr.append_json(out);
    }
    out.append_char(']');
}

fn void add_admin_socket(http::WebSocketConnection* ws) {
    if (ws == null) return;
    admin_sockets.push(ws);

    DString msg;
    msg.init(tmem, 1024);
    msg.appendf(`{"event":%d,"data":{"logs":[`, (int)WS_DASHBOARD_INIT);

    mon_mutex.lock();
    foreach (i, &entry : logs) {
        if (i > 0) msg.append_char(',');
        entry.append_json(&msg);
    }
    msg.append(`],"transfers":`);
    append_transfers_json_locked(&msg, false);
    mon_mutex.unlock();

    msg.append(`}}`);
    (void)ws.send_text(msg.str_view());
}

fn void remove_admin_socket(http::WebSocketConnection* ws) {
    for (sz i = 0; i < admin_sockets.len(); ) {
        if (admin_sockets[i] == ws) {
            admin_sockets.remove_at(i);
        } else {
            i++;
        }
    }
}

fn bool is_admin_socket(http::WebSocketConnection* ws) {
    foreach (s : admin_sockets) if (s == ws) return true;
    return false;
}

fn void clear_logs() {
    mon_mutex.lock();
    foreach (&e : logs) e.free();
    logs.clear();
    mon_mutex.unlock();

    broadcast_raw_json(string::tformat(`{"event":%d,"data":null}`, (int)WS_CLEAR_LOGS));
}

fn void add_action_log(String action, String user, String ip, String detail) {
    DString msg;
    msg.init(tmem, 256);

    mon_mutex.lock();
    next_log_id++;
    ActionLogEntry entry = {
        .id = next_log_id,
        .time = fs_utils::format_local_now(mem),
        .action = action.copy(mem),
        .user = (user.len > 0 ? user : "guest").copy(mem),
        .ip = ip.copy(mem),
        .detail = detail.copy(mem),
    };
    logs.push(entry);
    while (logs.len() > MAX_LOGS) {
        logs[0].free();
        logs.remove_at(0);
    }

    msg.appendf(`{"event":%d,"data":`, (int)WS_ACTION_LOG);
    entry.append_json(&msg);
    msg.append_char('}');
    mon_mutex.unlock();

    broadcast_raw_json(msg.str_view());
}

fn ulong start_transfer(String type, String name, String ip, String user, long total_bytes) {
    mon_mutex.lock();
    next_transfer_id++;
    ulong id = next_transfer_id;
    long t_ms = now_ms();

    TransferEntry tr = {
        .id = id,
        .type = type.copy(mem),
        .name = name.copy(mem),
        .ip = ip.copy(mem),
        .user = (user.len > 0 ? user : "guest").copy(mem),
        .total_bytes = total_bytes,
        .transferred_bytes = 0,
        .last_sample_bytes = 0,
        .last_sample_ms = t_ms,
        .speed_bps = 0.0,
    };
    transfers.push(tr);
    mon_mutex.unlock();

    push_transfers_now(false);
    return id;
}

fn void update_transfer(ulong id, long delta_bytes) {
    if (id == 0 || delta_bytes <= 0) return;
    mon_mutex.lock();
    foreach (&tr : transfers) {
        if (tr.id == id) {
            tr.transferred_bytes += delta_bytes;
            break;
        }
    }
    mon_mutex.unlock();
}

fn void end_transfer(ulong id) {
    if (id == 0) return;
    bool removed = false;
    mon_mutex.lock();
    for (sz i = 0; i < transfers.len(); ) {
        if (transfers[i].id == id) {
            transfers[i].free();
            transfers.remove_at(i);
            removed = true;
        } else {
            i++;
        }
    }
    mon_mutex.unlock();

    if (removed) push_transfers_now(false);
}

fn void push_transfers_now(bool sample_speed) {
    if (admin_sockets.len() == 0) return;
    DString msg;
    msg.init(tmem, 512);
    msg.appendf(`{"event":%d,"data":`, (int)WS_TRANSFERS_UPDATE);
    mon_mutex.lock();
    append_transfers_json_locked(&msg, sample_speed);
    mon_mutex.unlock();
    msg.append_char('}');
    broadcast_raw_json(msg.str_view());
}

fn void? monitor_broadcast_task(void* arg) {
    while (true) {
        aio::sleep(500_000)!; // 500ms
        if (admin_sockets.len() > 0) {
            push_transfers_now(true);
        }
    }
}
