module liliumfs::ws_handler;

import ext::encoding::json;
import ext::aio;
import ext::aio::http;
import ext::io::cfile;
import liliumfs::auth;
import liliumfs::fs_utils;
import liliumfs::sources;
import liliumfs::monitor;

struct WsSessionArg {
    bool is_admin;
    String username;
    String client_ip;
}

struct Upload_file {
    bool active;
    bool file_open;
    cfile::File file;
    String full_path;
    String file_name;
    long expected_size;
    long received_size;
    ulong transfer_id;
}

fn void Upload_file.cleanup(&self, String username, String client_ip) {
    if (!self.active) return;
    monitor::end_transfer(self.transfer_id);
    if (self.file_open) {
        (void)self.file.close();
        self.file_open = false;
    }
    if (self.received_size < self.expected_size && self.full_path.len > 0) {
        fs_utils::remove_file(self.full_path);
        monitor::add_action_log("UPLOAD_ABORTED", username, client_ip, self.file_name);
    }
    if (self.full_path.len > 0) mem::free(self.full_path.ptr);
    if (self.file_name.len > 0) mem::free(self.file_name.ptr);
    *self = {};
}

fn void emit_upload_event(http::WebSocketConnection* ws, char ev, String msg_text) @local {
    (void)ws.send_text(string::tformat(`{"event":%d,"data":"%s"}`, (int)ev, msg_text));
}

fn void? ws_session_loop(http::WebSocketConnection* ws, void* v_arg) {
    WsSessionArg* sess = (WsSessionArg*)v_arg;
    defer {
        if (sess != null) {
            if (sess.username.len > 0) mem::free(sess.username.ptr);
            if (sess.client_ip.len > 0) mem::free(sess.client_ip.ptr);
            mem::free(sess);
        }
    }

    Upload_file upload = {};
    defer {
        if (sess != null && sess.is_admin) {
            monitor::remove_admin_socket(ws);
        }
        upload.cleanup(sess != null ? sess.username : "", sess != null ? sess.client_ip : "");
    }

    if (sess != null && sess.is_admin) {
        monitor::add_admin_socket(ws);
    }

    while (ws.is_open()) {
        http::WebSocketMessage? res = ws.receive();
        if (catch err = res) {
            if (err == http::WS_CONNECTION_CLOSED || err == http::WS_CONNECTION_TRUNCATED) {
                return;
            }
            return err~;
        }

        http::WebSocketMessage msg = res;
        defer msg.free();

        if (msg.is_binary()) {
            if (upload.active && upload.file_open && msg.data.len > 0) {
                sz? written = upload.file.write(msg.data);
                if (catch written) {
                    emit_upload_event(ws, monitor::WS_UPLOAD_ERROR, "Write failed");
                    upload.cleanup(sess.username, sess.client_ip);
                    continue;
                }
                upload.received_size += (long)written;
                monitor::update_transfer(upload.transfer_id, (long)written);
            }
            continue;
        }

        if (msg.is_text()) {
            json::JsonValue? val = json::decode(tmem, msg.text());
            if (catch val) continue;
            defer val.free();

            json::JsonObject? obj = val.as_object();
            if (catch obj) continue;

            long ev = obj.get_int("event") ?? -1;
            switch (ev) {
                case monitor::WS_SEND:
                    if (try s = obj.get_string("data")) {
                        (void)ws.send_text(s);
                    }

                case monitor::WS_UPLOAD_START:
                    if (!upload.active) {
                        json::JsonObject? data = obj.get_object("data");
                        if (catch data) {
                            emit_upload_event(ws, monitor::WS_UPLOAD_ERROR, "Could not create file");
                            continue;
                        }
                        String raw_name = (data.get_string("name") ?? "").trim();
                        String rel_path = fs_utils::url_decode(data.get_string("path") ?? "", false, tmem);

                        if (!fs_utils::is_safe_relative_segment(raw_name)) {
                            emit_upload_event(ws, monitor::WS_UPLOAD_ERROR, "Could not create file");
                            continue;
                        }

                        sources::ResolvedTarget target = sources::resolve_path(rel_path, sess.username);
                        if (target.kind != TargetKind.TARGET_REAL_DIR || !target.can_upload) {
                            emit_upload_event(ws, monitor::WS_UPLOAD_ERROR, "Could not create file");
                            continue;
                        }

                        String unique_name = fs_utils::make_unique_filename(target.real_path, raw_name, tmem);
                        String? full_path = fs_utils::resolve_safe_under_root(target.real_path, unique_name, tmem);
                        if (catch full_path) {
                            emit_upload_event(ws, monitor::WS_UPLOAD_ERROR, "Could not create file");
                            continue;
                        }

                        cfile::File? fp = cfile::open(full_path, "wb");
                        if (catch fp) {
                            emit_upload_event(ws, monitor::WS_UPLOAD_ERROR, "Could not create file");
                            continue;
                        }

                        upload.active = true;
                        upload.file_open = true;
                        upload.file = fp;
                        upload.full_path = full_path.copy(mem);
                        upload.file_name = unique_name.copy(mem);
                        upload.expected_size = data.get_int("size") ?? 0;
                        upload.received_size = 0;
                        upload.transfer_id = monitor::start_transfer("upload", unique_name, sess.client_ip, sess.username, upload.expected_size);
                        monitor::add_action_log("UPLOAD", sess.username, sess.client_ip, string::tformat("%s/%s", rel_path, unique_name));
                        emit_upload_event(ws, monitor::WS_UPLOAD_START, "Ready to upload");
                    }

                case monitor::WS_UPLOAD_COMPLETED:
                    upload.cleanup(sess.username, sess.client_ip);

                case monitor::WS_CLEAR_LOGS:
                    if (monitor::is_admin_socket(ws)) {
                        monitor::clear_logs();
                    }
            }
        }
    }
}

fn http::Response*? handle_ws_upgrade(http::Ctx* c) {
    String mode = c.query("mode") ?? "";
    if (mode == "admin") {
        if (!auth::can_access_admin(c)) {
            return sources::send_status(c, 403, "Forbidden")!;
        }
        WsSessionArg* arg = mem::alloc(WsSessionArg);
        *arg = {
            .is_admin = true,
            .username = auth::get_request_username(c).copy(mem),
            .client_ip = monitor::get_client_ip(c, mem),
        };
        return c.upgrade_websocket_session(&ws_session_loop, arg)!;
    }

    String rel_path = fs_utils::url_decode(c.query("path") ?? "", false, tmem);
    String username = auth::get_request_username(c);
    sources::ResolvedTarget target = sources::resolve_path(rel_path, username);
    if (target.kind != TargetKind.TARGET_REAL_DIR || !target.can_upload) {
        return sources::send_status(c, 403, "Forbidden")!;
    }

    WsSessionArg* arg = mem::alloc(WsSessionArg);
    *arg = {
        .is_admin = false,
        .username = username.copy(mem),
        .client_ip = monitor::get_client_ip(c, mem),
    };
    return c.upgrade_websocket_session(&ws_session_loop, arg)!;
}
