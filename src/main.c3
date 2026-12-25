module liliumfs;

import std::io;
import std::core::dstring;
import std::collections::list;
import ext::encoding::json;
import ext::aio;
import ext::aio::http;
import liliumfs::types;
import liliumfs::config;
import liliumfs::auth;
import liliumfs::fs_utils;
import liliumfs::sources;
import liliumfs::accounts;
import liliumfs::monitor;
import liliumfs::ws_handler;
import liliumfs::tar;

const String VERSION = "0.1.4.1";

// Active server pointer for live port reload (changeSettings)
http::ApplicationServer* active_server = null;
ushort next_reload_port = 0;
bool port_reload_requested = false;

fn void log_admin(http::Ctx* c, String detail) @local {
    String user = auth::get_request_username(c);
    monitor::add_action_log("ADMIN", user.len > 0 ? user : "localhost", monitor::get_client_ip(c), detail);
}

struct LoginJob @local {
    String password;
    String hashed;
}

fn void* login_hash_worker(void* v_arg) @local {
    LoginJob* job = (LoginJob*)v_arg;
    job.hashed = auth::hash_with_config_key(job.password, mem);
    return v_arg;
}

struct RangeStreamArg @local {
    String file_path;
    long start;
    long length;
    ulong transfer_id;
}

fn void? range_file_stream_writer(aio::Stream* stream, void* v_arg) @local {
    RangeStreamArg* arg = (RangeStreamArg*)v_arg;
    defer {
        monitor::end_transfer(arg.transfer_id);
        if (arg.file_path.len > 0) mem::free(arg.file_path.ptr);
        mem::free(arg);
    }

    aio::File*? f = aio::file_open(arg.file_path, "rb");
    if (catch f) return;
    defer f.free();

    if (arg.start > 0) {
        f.seek(arg.start, 0)!;
    }

    char[] buf = mem::alloc_array(char, 65536);
    defer mem::free(buf.ptr);

    long remaining = arg.length;
    while (remaining > 0) {
        sz want = remaining > 65536 ? 65536 : (sz)remaining;
        sz n = f.read(buf[0:want])!;
        if (n == 0) break;
        http::write_chunk(stream, buf[0:n])!;
        monitor::update_transfer(arg.transfer_id, (long)n);
        remaining -= (long)n;
    }
}

fn bool parse_byte_range(String range_hdr, long file_size, long* out_start, long* out_end) @local {
    if (!range_hdr.starts_with("bytes=")) return false;
    String spec = range_hdr[6..].trim();
    if (spec.len == 0 || file_size <= 0) return false;

    sz? dash = spec.index_of_char('-');
    if (catch dash) return false;

    String start_str = spec[0:dash];
    String end_str = spec[dash + 1..];

    if (start_str.len == 0 && end_str.len > 0) {
        long? suffix = end_str.to_long();
        if (catch suffix) return false;
        if (suffix <= 0) return false;
        long s = file_size - suffix;
        if (s < 0) s = 0;
        *out_start = s;
        *out_end = file_size - 1;
        return true;
    }
    if (start_str.len > 0) {
        long? s = start_str.to_long();
        if (catch s) return false;
        if (s < 0 || s >= file_size) return false;
        if (end_str.len == 0) {
            *out_start = s;
            *out_end = file_size - 1;
            return true;
        }
        long? e = end_str.to_long();
        if (catch e) return false;
        if (e < s) return false;
        if (e >= file_size) e = file_size - 1;
        *out_start = s;
        *out_end = e;
        return true;
    }
    return false;
}

fn http::Response*? handle_user_get_sources(http::Ctx* c, String raw_rel) @local {
    String rel = fs_utils::url_decode(raw_rel, false, tmem);
    String username = auth::get_request_username(c);

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    sources::ResolvedTarget target = sources::resolve_path(rel, username);
    bool can_see = target.can_see;
    bool can_upload = target.can_upload;
    bool can_delete = target.can_delete;
    bool can_download = target.can_download;
    long total_size = 0;

    DString dirs_json;
    dirs_json.init(tmem, 256);
    dirs_json.append_char('[');
    sz dir_count = 0;

    DString files_json;
    files_json.init(tmem, 256);
    files_json.append_char('[');
    sz file_count = 0;

    switch (target.kind) {
        case TargetKind.TARGET_ROOT:
            foreach (&d : config::config.dirs) {
                if (sources::can_access_source(username, &d.can_see)) {
                    if (dir_count > 0) dirs_json.append_char(',');
                    dirs_json.append(`{"name":`);
                    types::json_append_escaped(&dirs_json, d.name);
                    dirs_json.append(`,"time":`);
                    types::json_append_escaped(&dirs_json, fs_utils::get_file_mtime_utc(d.src, tmem));
                    dirs_json.append_char('}');
                    dir_count++;
                }
            }
            foreach (&f : config::config.files) {
                if (sources::can_access_source(username, &f.can_see)) {
                    if (file_count > 0) files_json.append_char(',');
                    files_json.append(`{"name":`);
                    types::json_append_escaped(&files_json, f.name);
                    files_json.append(`,"time":`);
                    types::json_append_escaped(&files_json, fs_utils::get_file_mtime_utc(f.src, tmem));
                    files_json.appendf(`,"size":%d}`, fs_utils::get_file_size(f.src));
                    file_count++;
                }
            }
            foreach (&vd : config::config.vds) {
                if (sources::can_access_source(username, &vd.can_see)) {
                    if (dir_count > 0) dirs_json.append_char(',');
                    dirs_json.append(`{"name":`);
                    types::json_append_escaped(&dirs_json, vd.name);
                    dirs_json.append(`,"time":""}`);
                    dir_count++;
                }
            }

        case TargetKind.TARGET_VIRTUAL_DIR:
            can_see = true;
            can_download = false;
            foreach (&vd : config::config.vds) {
                if (vd.name == target.vd_name) {
                    foreach (&d : vd.dirs) {
                        if (sources::can_access_source(username, &d.can_see)) {
                            if (dir_count > 0) dirs_json.append_char(',');
                            dirs_json.append(`{"name":`);
                            types::json_append_escaped(&dirs_json, d.name);
                            dirs_json.append(`,"time":`);
                            types::json_append_escaped(&dirs_json, fs_utils::get_file_mtime_utc(d.src, tmem));
                            dirs_json.append_char('}');
                            dir_count++;
                        }
                    }
                    foreach (&f : vd.files) {
                        if (sources::can_access_source(username, &f.can_see)) {
                            if (file_count > 0) files_json.append_char(',');
                            files_json.append(`{"name":`);
                            types::json_append_escaped(&files_json, f.name);
                            files_json.append(`,"time":`);
                            types::json_append_escaped(&files_json, fs_utils::get_file_mtime_utc(f.src, tmem));
                            files_json.appendf(`,"size":%d}`, fs_utils::get_file_size(f.src));
                            file_count++;
                        }
                    }
                    break;
                }
            }

        case TargetKind.TARGET_REAL_DIR:
            if (can_see) {
                String abs = target.real_path;
                List{String} n_dirs = fs_utils::get_directories(abs, tmem);
                List{String} n_files = fs_utils::get_files(abs, tmem);
                total_size = fs_utils::get_directory_size(abs);

                foreach (name : n_dirs) {
                    String full = string::tformat("%s/%s", abs, name);
                    if (dir_count > 0) dirs_json.append_char(',');
                    dirs_json.append(`{"name":`);
                    types::json_append_escaped(&dirs_json, name);
                    dirs_json.append(`,"time":`);
                    types::json_append_escaped(&dirs_json, fs_utils::get_file_mtime_utc(full, tmem));
                    dirs_json.append_char('}');
                    dir_count++;
                }
                foreach (name : n_files) {
                    String full = string::tformat("%s/%s", abs, name);
                    if (file_count > 0) files_json.append_char(',');
                    files_json.append(`{"name":`);
                    types::json_append_escaped(&files_json, name);
                    files_json.append(`,"time":`);
                    types::json_append_escaped(&files_json, fs_utils::get_file_mtime_utc(full, tmem));
                    files_json.appendf(`,"size":%d}`, fs_utils::get_file_size(full));
                    file_count++;
                }
            }

        default:
            break;
    }

    dirs_json.append_char(']');
    files_json.append_char(']');

    DString res;
    res.init(tmem, dirs_json.len() + files_json.len() + 128);
    res.appendf(
        `{"dirs":%s,"files":%s,"can_see":%s,"can_upload":%s,"can_delete":%s,"can_download":%s,"total_size":%d}`,
        dirs_json.str_view(),
        files_json.str_view(),
        can_see ? "true" : "false",
        can_upload ? "true" : "false",
        can_delete ? "true" : "false",
        can_download ? "true" : "false",
        total_size
    );
    return c.json(res.str_view())!;
}

fn http::Response*? handle_static_client_file(http::Ctx* c, String root, String rel, bool fallback_index) @local {
    String decoded = fs_utils::url_decode(rel, false, tmem);
    String? safe = fs_utils::resolve_safe_under_root(root, decoded, tmem);
    if (catch safe) return sources::send_status(c, 400, "This path is not exist")!;
    if (!fs_utils::is_path_exist(safe)) return sources::send_status(c, 400, "This path is not exist")!;

    String file_path = safe;
    if (!fs_utils::is_file(file_path)) {
        if (!fallback_index) return sources::send_status(c, 404)!;
        file_path = string::tformat("%s/index.html", file_path);
        if (!fs_utils::is_file(file_path)) return sources::send_status(c, 400, "No page here")!;
    }

    c.content_type(fs_utils::get_mime_type(file_path))!;
    return c.file(file_path, (sz)fs_utils::get_file_size(file_path))!;
}

fn http::Response*? handle_main_or_download(http::Ctx* c, String raw_rel) @local {
    String rel = fs_utils::url_decode(raw_rel, false, tmem);
    while (rel.ends_with("/")) rel = rel[0:rel.len - 1];

    String username = auth::get_request_username(c);
    sources::ResolvedTarget target = sources::resolve_path(rel, username);

    if (target.kind != TargetKind.TARGET_REAL_FILE) {
        String index_path = fs_utils::app_path("client/index.html", tmem);
        if (!fs_utils::is_file(index_path)) return sources::send_status(c, 404, "client/index.html not found")!;
        c.content_type("text/html; charset=utf-8")!;
        return c.file(index_path, (sz)fs_utils::get_file_size(index_path))!;
    }

    if (!target.can_download) {
        return sources::send_status(c, 403, "Forbidden content")!;
    }

    String abs_path = target.real_path;
    if (!fs_utils::is_file(abs_path)) {
        return sources::send_status(c, 500, "Cannot open file")!;
    }

    long file_size = fs_utils::get_file_size(abs_path);
    long start = 0;
    long end = file_size > 0 ? file_size - 1 : 0;
    bool is_partial = false;

    String range_hdr = (c.req_header("Range") ?? "").trim();
    if (range_hdr.len > 0) {
        if (range_hdr.starts_with("bytes=")) {
            if (!parse_byte_range(range_hdr, file_size, &start, &end)) {
                c.header("Content-Range", string::tformat("bytes */%d", file_size))!;
                return sources::send_status(c, 416, "Range Not Satisfiable")!;
            }
            is_partial = true;
        }
    }

    long content_len = file_size == 0 ? 0 : (end - start + 1);
    String base_name = fs_utils::path_basename(abs_path);
    String encoded_name = fs_utils::url_encode(base_name, tmem);
    ushort status = is_partial ? 206 : 200;

    c.status(status)!;
    c.content_type(fs_utils::get_mime_type(abs_path))!;
    c.header("Content-Disposition", string::tformat(`inline; filename="%s"; filename*=UTF-8''%s`, encoded_name, encoded_name))!;
    c.header("Accept-Ranges", "bytes")!;
    if (is_partial) {
        c.header("Content-Range", string::tformat("bytes %d-%d/%d", start, end, file_size))!;
    }

    if (c.method() == "HEAD") {
        c.header("Content-Length", string::tformat("%d", content_len))!;
        return c.empty()!;
    }

    String client_ip = monitor::get_client_ip(c);
    if (!is_partial || start == 0) {
        monitor::add_action_log("DOWNLOAD", username, client_ip, rel);
    }

    if (content_len == 0) {
        return c.empty()!;
    }

    ulong transfer_id = monitor::start_transfer("download", base_name, client_ip, username, content_len);
    RangeStreamArg* sarg = mem::alloc(RangeStreamArg);
    *sarg = {
        .file_path = abs_path.copy(mem),
        .start = start,
        .length = content_len,
        .transfer_id = transfer_id,
    };
    http::Response* res = c.stream(&range_file_stream_writer, sarg)!;
    c.status(status)!;
    c.content_type(fs_utils::get_mime_type(abs_path))!;
    c.header("Content-Disposition", string::tformat(`inline; filename="%s"; filename*=UTF-8''%s`, encoded_name, encoded_name))!;
    c.header("Accept-Ranges", "bytes")!;
    if (is_partial) {
        c.header("Content-Range", string::tformat("bytes %d-%d/%d", start, end, file_size))!;
    }
    return res;
}

fn void register_routes(http::Application* app) @local {
    // Global CORS + Private Network Access + no-cache middleware
    app.use(fn (c, next) {
        http::Response* res = next(c)!;
        if (res != null) {
            res.header("Access-Control-Allow-Origin", "*")!;
            res.header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")!;
            res.header("Access-Control-Allow-Headers", "Content-Type, Authorization, Range, *")!;
            res.header("Access-Control-Allow-Private-Network", "true")!;
            res.header("Cross-Origin-Resource-Policy", "cross-origin")!;
            res.header("Cache-Control", "no-store, no-cache, must-revalidate")!;
            res.header("Pragma", "no-cache")!;
        }
        return res;
    });

    // Global OPTIONS (preflight)
    app.options("/*", fn (c) => sources::send_status(c, 204)!)!!;

    // --- Admin API: Sources & Drives ---
    app.get("/__/admin/api/getDrives", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        return sources::handle_get_drives(c)!;
    })!!;

    app.get("/__/admin/api/getDirectoryContents/*", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        return sources::handle_get_directory_contents(c, c.splat() ?? "")!;
    })!!;

    app.get("/__/admin/api/getSources", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        return sources::handle_get_sources(c)!;
    })!!;

    app.post("/__/admin/api/addSources", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_add_sources(c)!;
        if (res.status == 200) log_admin(c, "Added sources");
        return res;
    })!!;

    app.post("/__/admin/api/changeSource", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_change_source(c)!;
        if (res.status == 200) log_admin(c, "Updated source");
        return res;
    })!!;

    app.post("/__/admin/api/deleteSource", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_delete_source(c)!;
        if (res.status == 200) log_admin(c, "Deleted source");
        return res;
    })!!;

    app.post("/__/admin/api/addVirtualRoot", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_add_virtual_dir(c)!;
        if (res.status == 200) log_admin(c, "Added virtual root");
        return res;
    })!!;

    app.post("/__/admin/api/changeVirtualRoot", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_change_virtual_dir(c)!;
        if (res.status == 200) log_admin(c, "Updated virtual root");
        return res;
    })!!;

    app.post("/__/admin/api/deleteVirtualRoot", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_delete_virtual_dir(c)!;
        if (res.status == 200) log_admin(c, "Deleted virtual root");
        return res;
    })!!;

    app.post("/__/admin/api/addVirtualChild", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_add_virtual_child(c)!;
        if (res.status == 200) log_admin(c, "Added virtual child");
        return res;
    })!!;

    app.post("/__/admin/api/changeVirtualChild", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_change_virtual_child(c)!;
        if (res.status == 200) log_admin(c, "Updated virtual child");
        return res;
    })!!;

    app.post("/__/admin/api/deleteVirtualChild", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = sources::handle_delete_virtual_child(c)!;
        if (res.status == 200) log_admin(c, "Deleted virtual child");
        return res;
    })!!;

    // --- Admin API: Settings ---
    app.get("/__/admin/api/getSettings", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        config::config.mutex.lock();
        ushort port = config::config.port;
        config::config.mutex.unlock();
        return c.json(string::tformat(`{"port":%d}`, (int)port))!;
    })!!;

    app.post("/__/admin/api/changeSettings", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        if (!sources::has_json_content_type(c)) return sources::send_status(c, 415, "Unsupported Media Type")!;

        json::JsonValue? val = json::decode(tmem, c.body_text());
        if (catch val) return sources::send_status(c, 400, "Invalid JSON")!;
        defer val.free();

        json::JsonObject? body = val.as_object();
        if (catch body) return sources::send_status(c, 400, "Expected JSON object")!;

        long port_val = body.get_int("port") ?? -1;
        if (port_val < 1 || port_val > 65535) {
            return sources::send_status(c, 400, "Invalid port (must be between 1 and 65535)")!;
        }

        ushort new_port = (ushort)port_val;
        config::config.mutex.lock();
        ushort old_port = config::config.port;
        if (new_port == old_port) {
            config::config.mutex.unlock();
            return sources::send_status(c, 200)!;
        }
        config::config.port = new_port;
        config::write_config_locked();
        config::config.mutex.unlock();

        monitor::add_action_log("ADMIN", "", monitor::get_client_ip(c), string::tformat("Changed port to %d", (int)new_port));

        next_reload_port = new_port;
        port_reload_requested = true;
        if (active_server != null) {
            (void)active_server.close();
        }

        c.header("Connection", "close")!;
        return sources::send_status(c, 200)!;
    })!!;

    // --- Admin API: Accounts & Init ---
    app.get("/__/admin/api/getAccounts", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        return accounts::handle_get_accounts(c)!;
    })!!;

    app.post("/__/admin/api/addAccount", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = accounts::handle_add_account(c)!;
        if (res.status == 200) log_admin(c, "Added account");
        return res;
    })!!;

    app.post("/__/admin/api/deleteAccount", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = accounts::handle_delete_account(c)!;
        if (res.status == 200) log_admin(c, "Deleted account");
        return res;
    })!!;

    app.post("/__/admin/api/changeAccount", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        http::Response* res = accounts::handle_change_account(c)!;
        if (res.status == 200) log_admin(c, "Updated account");
        return res;
    })!!;

    app.get("/__/admin/api/init", fn (c) {
        if (!auth::can_access_admin(c)) return sources::send_status(c, 403, "Forbidden")!;
        config::config.mutex.lock();
        sz count = config::config.accounts.len();
        config::config.mutex.unlock();
        return sources::send_status(c, count == 0 ? 200 : 503)!;
    })!!;

    // --- Static Admin & SvelteKit Assets ---
    app.get("/__/admin", fn (c) => handle_static_client_file(c, fs_utils::app_path("client/__/admin", tmem), "", true)!)!!;
    app.get("/__/admin/*", fn (c) => handle_static_client_file(c, fs_utils::app_path("client/__/admin", tmem), c.splat() ?? "", true)!)!!;
    app.get("/_app/*", fn (c) => handle_static_client_file(c, fs_utils::app_path("client/_app", tmem), c.splat() ?? "", false)!)!!;
    app.get("/_static/*", fn (c) => handle_static_client_file(c, fs_utils::app_path("client", tmem), c.splat() ?? "", false)!)!!;

    // --- User API ---
    app.get("/__/api/getSources", fn (c) => handle_user_get_sources(c, "")!)!!;
    app.get("/__/api/getSources/*", fn (c) => handle_user_get_sources(c, c.splat() ?? "")!)!!;

    app.post("/__/api/deleteSources", fn (c) {
        json::JsonValue? val = json::decode(tmem, c.body_text());
        if (catch val) return sources::send_status(c, 400, "Invalid JSON")!;
        defer val.free();

        json::JsonObject? body = val.as_object();
        if (catch body) return sources::send_status(c, 400, "Expected JSON object")!;

        String username = auth::get_request_username(c);
        String rel_path = fs_utils::url_decode(body.get_string("relative_path") ?? "", false, tmem);

        sources::ResolvedTarget target = sources::resolve_path(rel_path, username);
        if (target.kind != TargetKind.TARGET_REAL_DIR) return sources::send_status(c, 400)!;
        if (!target.can_delete) return sources::send_status(c, 401)!;

        List{String} safe_dirs;
        safe_dirs.init(tmem);
        if (try dirs = body.get_array("dirs")) {
            for (sz i = 0; i < dirs.len(); i++) {
                String name = dirs.get_string(i) ?? "";
                if (!fs_utils::is_safe_relative_segment(name)) return sources::send_status(c, 400, "Invalid path")!;
                String? full = fs_utils::resolve_safe_under_root(target.real_path, name, tmem);
                if (catch full) return sources::send_status(c, 400, "Invalid path")!;
                safe_dirs.push(full);
            }
        }

        List{String} safe_files;
        safe_files.init(tmem);
        if (try files = body.get_array("files")) {
            for (sz i = 0; i < files.len(); i++) {
                String name = files.get_string(i) ?? "";
                if (!fs_utils::is_safe_relative_segment(name)) return sources::send_status(c, 400, "Invalid path")!;
                String? full = fs_utils::resolve_safe_under_root(target.real_path, name, tmem);
                if (catch full) return sources::send_status(c, 400, "Invalid path")!;
                safe_files.push(full);
            }
        }

        foreach (dp : safe_dirs) if (!fs_utils::remove_directory_recursive(dp)) return sources::send_status(c, 500)!;
        foreach (fp : safe_files) if (!fs_utils::remove_file(fp)) return sources::send_status(c, 500)!;

        monitor::add_action_log(
            "DELETE",
            username,
            monitor::get_client_ip(c),
            string::tformat("%s (%d dirs, %d files)", rel_path, safe_dirs.len(), safe_files.len())
        );
        return sources::send_status(c, 200)!;
    })!!;

    app.post("/__/api/makeDirectory", fn (c) {
        json::JsonValue? val = json::decode(tmem, c.body_text());
        if (catch val) return sources::send_status(c, 400, "Invalid JSON")!;
        defer val.free();

        json::JsonObject? body = val.as_object();
        if (catch body) return sources::send_status(c, 400, "Expected JSON object")!;

        String username = auth::get_request_username(c);
        String name = (body.get_string("name") ?? "").trim();
        String rel_path = fs_utils::url_decode(body.get_string("relative_path") ?? "", false, tmem);

        if (!fs_utils::is_safe_relative_segment(name)) return sources::send_status(c, 400, "Invalid directory name")!;

        sources::ResolvedTarget target = sources::resolve_path(rel_path, username);
        if (target.kind != TargetKind.TARGET_REAL_DIR) return sources::send_status(c, 400)!;
        if (!target.can_upload) return sources::send_status(c, 401)!;

        String? new_dir = fs_utils::resolve_safe_under_root(target.real_path, name, tmem);
        if (catch new_dir) return sources::send_status(c, 400, "Invalid directory name")!;

        if (fs_utils::make_directory(new_dir)) {
            monitor::add_action_log("MKDIR", username, monitor::get_client_ip(c), string::tformat("%s/%s", rel_path, name));
            return sources::send_status(c, 200)!;
        }
        return sources::send_status(c, 400)!;
    })!!;

    // --- Auth API ---
    app.get("/__/api/authenticate", fn (c) {
        String id = auth::get_auth_cookie(c);
        if (id.len == 0) return sources::send_status(c, 401)!;
        if (auth::is_auth_valid_id(id)) return sources::send_status(c, 200)!;
        c.set_cookie(auth::make_clear_auth_cookie())!;
        return sources::send_status(c, 401)!;
    })!!;

    app.get("/__/api/authorize", fn (c) {
        String id = auth::get_auth_cookie(c);
        if (id.len == 0) return sources::send_status(c, 401)!;
        if (auth::is_auth_valid_id(id) && auth::is_admin_id(id)) return sources::send_status(c, 200)!;
        return sources::send_status(c, 401)!;
    })!!;

    app.get("/__/api/info", fn (c) {
        String username = auth::get_request_username(c);
        return sources::send_status(c, 200, username)!;
    })!!;

    app.get("/__/api/logout", fn (c) {
        String id = auth::get_auth_cookie(c);
        String username = "";
        if (id.len > 0) {
            if (auth::is_auth_valid_id(id)) username = auth::get_session_username(id, tmem);
            auth::remove_session(id);
        }
        monitor::add_action_log("LOGOUT", username, monitor::get_client_ip(c), "Logged out");
        c.set_cookie(auth::make_clear_auth_cookie())!;
        return sources::send_status(c, 200)!;
    })!!;

    app.post("/__/api/login", fn (c) {
        json::JsonValue? val = json::decode(tmem, c.body_text());
        if (catch val) return sources::send_status(c, 400, "Invalid JSON")!;
        defer val.free();

        json::JsonObject? body = val.as_object();
        if (catch body) return sources::send_status(c, 400, "Expected JSON object")!;

        String username = body.get_string("username") ?? "";
        String password = body.get_string("password") ?? "";
        String client_ip = monitor::get_client_ip(c);

        LoginJob job = { .password = password, .hashed = "" };
        aio::run_in_executor(&login_hash_worker, &job)!;
        defer if (job.hashed.len > 0) mem::free(job.hashed.ptr);

        if (job.hashed.len > 0 && auth::is_credentials_valid(username, job.hashed)) {
            monitor::add_action_log("LOGIN", username, client_ip, "Login succeeded");
            String sid = auth::generate_session_id(username, tmem);
            c.set_cookie(auth::make_set_auth_cookie(sid))!;
            return sources::send_status(c, 200)!;
        }
        monitor::add_action_log("LOGIN_FAILED", username, client_ip, "Invalid credentials");
        return sources::send_status(c, 401)!;
    })!!;

    // --- Streaming .tar download (/__/api/zip) ---
    app.post("/__/api/zip", fn (c) {
        String raw_body = c.body_text();
        String data_str = "";
        if (raw_body.starts_with("data=")) {
            data_str = fs_utils::url_decode(raw_body[5..], true, tmem);
        } else if (try idx = raw_body.index_of("data=")) {
            String rest = raw_body[idx + 5..];
            if (try amp = rest.index_of_char('&')) rest = rest[0:amp];
            data_str = fs_utils::url_decode(rest, true, tmem);
        } else {
            data_str = raw_body;
        }

        json::JsonValue? val = json::decode(tmem, data_str);
        if (catch val) return sources::send_status(c, 400, "Bad request")!;
        defer val.free();

        json::JsonObject? body = val.as_object();
        if (catch body) return sources::send_status(c, 400, "Bad request")!;

        String rel_path = body.get_string("relative_path") ?? "";
        while (rel_path.ends_with("/")) rel_path = rel_path[0:rel_path.len - 1];
        String base = fs_utils::path_basename(rel_path);
        String username = auth::get_request_username(c);

        sources::ResolvedTarget target = sources::resolve_path(rel_path, username);
        if (target.kind != TargetKind.TARGET_REAL_DIR || !target.can_download) {
            return sources::send_status(c, 403, "Forbidden")!;
        }

        tar::TarStreamArg* targ = mem::alloc(tar::TarStreamArg);
        targ.entries.init(mem);
        targ.transfer_id = 0;

        if (try dirs = body.get_array("dirs")) {
            for (sz i = 0; i < dirs.len(); i++) {
                String name = dirs.get_string(i) ?? "";
                if (!fs_utils::is_safe_relative_segment(name)) { targ.free(); return sources::send_status(c, 400, "Bad request")!; }
                String? full = fs_utils::resolve_safe_under_root(target.real_path, name, tmem);
                if (catch full) { targ.free(); return sources::send_status(c, 400, "Bad request")!; }
                targ.entries.push({ .rel_name = name.copy(mem), .abs_path = full.copy(mem) });
            }
        }
        if (try files = body.get_array("files")) {
            for (sz i = 0; i < files.len(); i++) {
                String name = files.get_string(i) ?? "";
                if (!fs_utils::is_safe_relative_segment(name)) { targ.free(); return sources::send_status(c, 400, "Bad request")!; }
                String? full = fs_utils::resolve_safe_under_root(target.real_path, name, tmem);
                if (catch full) { targ.free(); return sources::send_status(c, 400, "Bad request")!; }
                targ.entries.push({ .rel_name = name.copy(mem), .abs_path = full.copy(mem) });
            }
        }

        String archive_name = string::tformat("%s.tar", base.len > 0 ? base : "archive");
        String encoded = fs_utils::url_encode(archive_name, tmem);
        String client_ip = monitor::get_client_ip(c);

        targ.transfer_id = monitor::start_transfer("tar", archive_name, client_ip, username, 0);
        monitor::add_action_log("TAR", username, client_ip, archive_name);

        http::Response* res = c.stream(&tar::tar_stream_writer, targ)!;
        c.status(200)!;
        c.content_type("application/x-tar")!;
        c.header("Content-Encoding", "identity")!;
        c.header("Content-Disposition", string::tformat(`attachment; filename="%s"; filename*=UTF-8''%s`, encoded, encoded))!;
        return res;
    })!!;

    // --- WebSocket endpoint (/__/ws) ---
    app.get("/__/ws", fn (c) => ws_handler::handle_ws_upgrade(c)!)!!;

    // --- Catch-all: Main SPA & File Downloads (GET + HEAD) ---
    app.get("/", fn (c) => handle_main_or_download(c, "")!)!!;
    app.get("/*", fn (c) => handle_main_or_download(c, c.splat() ?? "")!)!!;
    app.head("/*", fn (c) => handle_main_or_download(c, c.splat() ?? "")!)!!;
}

fn void main() {
    config::init_config_mutex();
    auth::init_sessions();
    monitor::init_monitor();

    if (!config::load_config()) {
        io::printn("[ERROR] Failed to load config.json");
        return;
    }

    aio::run(fn (arg) {
        http::Application app;
        app.init();
        defer app.deinit();

        register_routes(&app);

        // Background tasks: session expiration (1h) + monitor dashboard broadcast (500ms)
        aio::spawn(&auth::session_cleanup_task)!;
        aio::spawn(&monitor::monitor_broadcast_task)!;

        config::config.mutex.lock();
        ushort current_port = config::config.port;
        config::config.mutex.unlock();

        io::printfn("LiliumFS_C3 version %s", VERSION);

        while (true) {
            port_reload_requested = false;
            io::printfn("Main page:  http://localhost:%d/", (int)current_port);
            io::printfn("Admin page: http://localhost:%d/__/admin/", (int)current_port);

            http::ApplicationServer server;
            server.init(&app, "0.0.0.0", current_port);
            active_server = &server;

            if (catch err = server.serve()) {
                if (!port_reload_requested) {
                    io::printfn("[ERROR] Server stopped on port %d: %s", (int)current_port, err);
                    active_server = null;
                    server.free();
                    break;
                }
            }

            active_server = null;
            server.free();

            if (!port_reload_requested) break;
            current_port = next_reload_port;
            io::printfn("[INFO] Reloading server on port %d...", (int)current_port);
        }
    })!!;
}
