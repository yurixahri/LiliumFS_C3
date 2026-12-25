module liliumfs::sources;

import std::collections::list;
import std::core::dstring;
import ext::encoding::json;
import ext::aio::http;
import liliumfs::types;
import liliumfs::config;
import liliumfs::fs_utils;

// Caller may or may not hold config.mutex (RecursiveMutex)
fn bool can_access_source(String username, Permission* perm) {
    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    if (perm.kind == PERM_STRING) {
        if (perm.mode == "Anyone") return true;
        if (perm.mode == "Any account") {
            if (username.len == 0) return false;
            foreach (&a : config::config.accounts) {
                if (a.username == username) return true;
            }
            return false;
        }
        return false;
    } else {
        if (username.len == 0) return false;
        foreach (a : perm.accounts) {
            if (a == username) return true;
        }
        return false;
    }
}

fn void remove_account_access_source(String username, Permission* perm) {
    if (perm.kind != PERM_LIST) return;
    for (sz i = 0; i < perm.accounts.len(); ) {
        if (perm.accounts[i] == username) {
            mem::free(perm.accounts[i].ptr);
            perm.accounts.remove_at(i);
        } else {
            i++;
        }
    }
}

enum TargetKind {
    TARGET_NOT_FOUND,
    TARGET_ROOT,
    TARGET_VIRTUAL_DIR,
    TARGET_REAL_DIR,
    TARGET_REAL_FILE,
}

struct ResolvedTarget {
    TargetKind kind;
    String real_path;
    String root_src;
    String vd_name;
    bool can_see;
    bool can_download;
    bool can_upload;
    bool can_delete;
}

fn ResolvedTarget resolve_from_dir(Directory_t* dir, String[] rest, String username) @local {
    DString joined;
    joined.init(tmem, 64);
    foreach (i, seg : rest) {
        if (i > 0) joined.append_char('/');
        joined.append(seg);
    }

    String? safe = fs_utils::resolve_safe_under_root(dir.src, joined.str_view(), tmem);
    if (catch safe) return {};
    if (!fs_utils::is_path_exist(safe)) return {};

    ResolvedTarget res;
    res.kind = fs_utils::is_file(safe) ? TARGET_REAL_FILE : TARGET_REAL_DIR;
    res.real_path = safe;
    res.root_src = dir.src.copy(tmem);
    res.can_see = can_access_source(username, &dir.can_see);
    res.can_download = can_access_source(username, &dir.can_download);
    res.can_upload = can_access_source(username, &dir.can_upload);
    res.can_delete = can_access_source(username, &dir.can_delete);
    return res;
}

fn ResolvedTarget resolve_path(String raw_relative_path, String username) {
    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    DString norm;
    norm.init(tmem, raw_relative_path.len);
    foreach (c : raw_relative_path) {
        norm.append_char(c == '\\' ? '/' : c);
    }
    String rel = norm.str_view();
    while (rel.starts_with("/")) rel = rel[1..];
    while (rel.ends_with("/")) rel = rel[0:rel.len - 1];

    if (rel.len == 0) {
        ResolvedTarget root;
        root.kind = TARGET_ROOT;
        root.can_see = true;
        return root;
    }

    String[] raw_parts = rel.tsplit("/");
    List{String} segments;
    segments.init(tmem);
    foreach (seg : raw_parts) {
        if (seg.len == 0) continue;
        if (!fs_utils::is_safe_relative_segment(seg)) return {};
        segments.push(seg);
    }
    if (segments.len() == 0) {
        ResolvedTarget root;
        root.kind = TARGET_ROOT;
        root.can_see = true;
        return root;
    }

    String first = segments[0];
    String[] seg_slice = segments.array_view();

    foreach (&dir : config::config.dirs) {
        if (first == dir.name) {
            return resolve_from_dir(dir, seg_slice[1..], username);
        }
    }

    if (segments.len() == 1) {
        foreach (&f : config::config.files) {
            if (first == f.name) {
                ResolvedTarget res;
                res.kind = TARGET_REAL_FILE;
                res.real_path = f.src.copy(tmem);
                res.root_src = f.src.copy(tmem);
                res.can_see = can_access_source(username, &f.can_see);
                res.can_download = can_access_source(username, &f.can_download);
                return res;
            }
        }
    }

    foreach (&vd : config::config.vds) {
        if (first == vd.name) {
            if (segments.len() == 1) {
                ResolvedTarget res;
                res.kind = TARGET_VIRTUAL_DIR;
                res.vd_name = vd.name.copy(tmem);
                res.can_see = can_access_source(username, &vd.can_see);
                res.can_download = can_access_source(username, &vd.can_download);
                return res;
            }

            String second = segments[1];
            foreach (&dir : vd.dirs) {
                if (second == dir.name) {
                    return resolve_from_dir(dir, seg_slice[2..], username);
                }
            }

            if (segments.len() == 2) {
                foreach (&f : vd.files) {
                    if (second == f.name) {
                        ResolvedTarget res;
                        res.kind = TARGET_REAL_FILE;
                        res.real_path = f.src.copy(tmem);
                        res.root_src = f.src.copy(tmem);
                        res.can_see = can_access_source(username, &f.can_see);
                        res.can_download = can_access_source(username, &f.can_download);
                        return res;
                    }
                }
            }
            return {};
        }
    }

    return {};
}

fn bool root_alias_exists_locked(String candidate) @local {
    foreach (&d : config::config.dirs) if (d.name == candidate) return true;
    foreach (&f : config::config.files) if (f.name == candidate) return true;
    foreach (&v : config::config.vds) if (v.name == candidate) return true;
    return false;
}

fn bool vd_alias_exists_locked(Vd_t* vd, String candidate) @local {
    foreach (&d : vd.dirs) if (d.name == candidate) return true;
    foreach (&f : vd.files) if (f.name == candidate) return true;
    return false;
}

fn String make_unique_root_alias_locked(String base_name) @local {
    if (!root_alias_exists_locked(base_name)) return base_name.copy(mem);
    ulong counter = 1;
    while (true) {
        String cand = string::tformat("%s (duplicated %d)", base_name, counter);
        if (!root_alias_exists_locked(cand)) return cand.copy(mem);
        counter++;
    }
}

fn String make_unique_vd_alias_locked(Vd_t* vd, String base_name) @local {
    if (!vd_alias_exists_locked(vd, base_name)) return base_name.copy(mem);
    ulong counter = 1;
    while (true) {
        String cand = string::tformat("%s (duplicated %d)", base_name, counter);
        if (!vd_alias_exists_locked(vd, cand)) return cand.copy(mem);
        counter++;
    }
}

fn http::Response*? send_status(http::Ctx* c, ushort code, String msg = "") {
    c.status(code)!;
    if (msg.len == 0) return c.empty()!;
    return c.text(msg)!;
}

fn bool has_json_content_type(http::Ctx* c) {
    String ct = c.req_header("Content-Type") ?? "";
    return ct.contains("application/json");
}

fn http::Response*? handle_get_drives(http::Ctx* c) {
    List{String} drives = fs_utils::get_mounted_volumes(tmem);
    DString out;
    out.init(tmem, 64);
    out.append_char('[');
    foreach (i, d : drives) {
        if (i > 0) out.append_char(',');
        types::json_append_escaped(&out, d);
    }
    out.append_char(']');
    return c.json(out.str_view())!;
}

fn http::Response*? handle_get_directory_contents(http::Ctx* c, String raw_subpath) {
    String path = fs_utils::url_decode(raw_subpath, false, tmem);
    $if !env::WIN32:
        if (!path.starts_with("/")) path = string::tformat("/%s", path);
    $endif

    if (!fs_utils::is_path_exist(path)) {
        return send_status(c, 500, "Invalid path")!;
    }

    List{String} dirs = fs_utils::get_directories(path, tmem);
    List{String} files = fs_utils::get_files(path, tmem);

    DString out;
    out.init(tmem, 256);
    out.append(`{"dirs":[`);
    foreach (i, d : dirs) {
        if (i > 0) out.append_char(',');
        types::json_append_escaped(&out, d);
    }
    out.append(`],"files":[`);
    foreach (i, f : files) {
        if (i > 0) out.append_char(',');
        types::json_append_escaped(&out, f);
    }
    out.append(`]}`);
    return c.json(out.str_view())!;
}

fn http::Response*? handle_get_sources(http::Ctx* c) {
    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    DString out;
    out.init(tmem, 512);
    out.append(`{"dirs":[`);
    foreach (i, &d : config::config.dirs) {
        if (i > 0) out.append_char(',');
        d.append_json(&out);
    }
    out.append(`],"files":[`);
    foreach (i, &f : config::config.files) {
        if (i > 0) out.append_char(',');
        f.append_json(&out);
    }
    out.append(`],"vds":[`);
    foreach (i, &vd : config::config.vds) {
        if (i > 0) out.append_char(',');
        vd.append_json(&out);
    }
    out.append(`]}`);
    return c.json(out.str_view())!;
}

fn http::Response*? handle_add_sources(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    if (try req_dirs = body.get_array("dirs")) {
        for (sz i = 0; i < req_dirs.len(); i++) {
            if (try obj = req_dirs.get_object(i)) {
                String req_src = obj.get_string("src") ?? "";
                bool exist = false;
                foreach (&d : config::config.dirs) if (d.src == req_src) { exist = true; break; }
                if (!exist) {
                    String name = fs_utils::sanitize_alias(obj.get_string("name") ?? "", tmem);
                    if (name.len == 0) name = "auto_name";
                    Directory_t d;
                    d.name = make_unique_root_alias_locked(name);
                    d.src = req_src.copy(mem);
                    d.can_see = types::perm_from_string("Anyone");
                    d.can_download = types::perm_from_string("Anyone");
                    d.can_upload = types::perm_from_string("No one");
                    d.can_delete = types::perm_from_string("No one");
                    config::config.dirs.push(d);
                }
            }
        }
    }

    if (try req_files = body.get_array("files")) {
        for (sz i = 0; i < req_files.len(); i++) {
            if (try obj = req_files.get_object(i)) {
                String req_src = obj.get_string("src") ?? "";
                bool exist = false;
                foreach (&f : config::config.files) if (f.src == req_src) { exist = true; break; }
                if (!exist) {
                    String name = fs_utils::sanitize_alias(obj.get_string("name") ?? "", tmem);
                    if (name.len == 0) name = "auto_name";
                    File_t f;
                    f.name = make_unique_root_alias_locked(name);
                    f.src = req_src.copy(mem);
                    f.can_see = types::perm_from_string("Anyone");
                    f.can_download = types::perm_from_string("Anyone");
                    config::config.files.push(f);
                }
            }
        }
    }

    config::write_config_locked();
    return send_status(c, 200)!;
}

fn http::Response*? handle_change_source(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    String type = body.get_string("type") ?? "";
    if (type != "dir" && type != "file") return send_status(c, 400, "Expect type")!;

    String req_name = fs_utils::sanitize_alias(body.get_string("name") ?? "", tmem);
    String req_src = body.get_string("src") ?? "";
    if (req_name.len == 0) return send_status(c, 400, "Name is empty")!;

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    foreach (&d : config::config.dirs) if (d.name == req_name && d.src != req_src) return send_status(c, 400, "Name already exists")!;
    foreach (&f : config::config.files) if (f.name == req_name && f.src != req_src) return send_status(c, 400, "Name already exists")!;
    foreach (&v : config::config.vds) if (v.name == req_name) return send_status(c, 400, "Name already exists")!;

    if (type == "dir") {
        foreach (&d : config::config.dirs) {
            if (d.src == req_src) {
                if (d.name.len > 0) mem::free(d.name.ptr);
                d.name = req_name.copy(mem);
                if (try v = body.get("can_see")) { d.can_see.free(); d.can_see = types::perm_from_json(v, "No one"); }
                if (try v = body.get("can_download")) { d.can_download.free(); d.can_download = types::perm_from_json(v, "No one"); }
                if (try v = body.get("can_upload")) { d.can_upload.free(); d.can_upload = types::perm_from_json(v, "No one"); }
                if (try v = body.get("can_delete")) { d.can_delete.free(); d.can_delete = types::perm_from_json(v, "No one"); }
                break;
            }
        }
    } else {
        foreach (&f : config::config.files) {
            if (f.src == req_src) {
                if (f.name.len > 0) mem::free(f.name.ptr);
                f.name = req_name.copy(mem);
                if (try v = body.get("can_see")) { f.can_see.free(); f.can_see = types::perm_from_json(v, "No one"); }
                if (try v = body.get("can_download")) { f.can_download.free(); f.can_download = types::perm_from_json(v, "No one"); }
                break;
            }
        }
    }

    config::write_config_locked();
    return send_status(c, 200)!;
}

fn http::Response*? handle_delete_source(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    String type = body.get_string("type") ?? "";
    if (type != "dir" && type != "file") return send_status(c, 400, "Expect type")!;
    String req_src = body.get_string("src") ?? "";

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    if (type == "dir") {
        for (sz i = 0; i < config::config.dirs.len(); ) {
            if (config::config.dirs[i].src == req_src) { config::config.dirs[i].free(); config::config.dirs.remove_at(i); } else { i++; }
        }
    } else {
        for (sz i = 0; i < config::config.files.len(); ) {
            if (config::config.files[i].src == req_src) { config::config.files[i].free(); config::config.files.remove_at(i); } else { i++; }
        }
    }

    config::write_config_locked();
    return send_status(c, 200)!;
}

fn http::Response*? handle_add_virtual_dir(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    String name = fs_utils::sanitize_alias(body.get_string("name") ?? "", tmem);
    if (name.len == 0) return send_status(c, 400, "Name is empty")!;

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    Vd_t vd;
    vd.name = make_unique_root_alias_locked(name);
    vd.dirs.init(mem);
    vd.files.init(mem);
    vd.can_see = types::perm_from_string("Anyone");
    vd.can_download = types::perm_from_string("Anyone");
    config::config.vds.push(vd);

    config::write_config_locked();
    return send_status(c, 200)!;
}

fn http::Response*? handle_change_virtual_dir(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    String old_name = body.get_string("old_name") ?? "";
    String new_name = fs_utils::sanitize_alias(body.get_string("new_name") ?? "", tmem);

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    if (old_name != new_name) {
        if (new_name.len == 0) return send_status(c, 400, "Name is empty")!;
        if (root_alias_exists_locked(new_name)) return send_status(c, 400, "Name already exists")!;
    }

    foreach (&vd : config::config.vds) {
        if (vd.name == old_name) {
            if (vd.name.len > 0) mem::free(vd.name.ptr);
            vd.name = new_name.copy(mem);
            if (try v = body.get("can_see")) { vd.can_see.free(); vd.can_see = types::perm_from_json(v, "No one"); }
            if (try v = body.get("can_download")) { vd.can_download.free(); vd.can_download = types::perm_from_json(v, "No one"); }
            break;
        }
    }

    config::write_config_locked();
    return send_status(c, 200)!;
}

fn http::Response*? handle_delete_virtual_dir(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    String name = body.get_string("name") ?? "";

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    for (sz i = 0; i < config::config.vds.len(); ) {
        if (config::config.vds[i].name == name) { config::config.vds[i].free(); config::config.vds.remove_at(i); } else { i++; }
    }

    config::write_config_locked();
    return send_status(c, 200)!;
}

fn http::Response*? handle_add_virtual_child(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    String vd_name = body.get_string("name") ?? "";

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    foreach (&vd : config::config.vds) {
        if (vd.name == vd_name) {
            if (try req_dirs = body.get_array("dirs")) {
                for (sz i = 0; i < req_dirs.len(); i++) {
                    if (try obj = req_dirs.get_object(i)) {
                        String req_src = obj.get_string("src") ?? "";
                        bool exist = false;
                        foreach (&d : vd.dirs) if (d.src == req_src) { exist = true; break; }
                        if (!exist) {
                            String cname = fs_utils::sanitize_alias(obj.get_string("name") ?? "", tmem);
                            if (cname.len == 0) cname = "auto_name";
                            Directory_t d;
                            d.name = make_unique_vd_alias_locked(vd, cname);
                            d.src = req_src.copy(mem);
                            d.can_see = types::perm_from_string("Anyone");
                            d.can_download = types::perm_from_string("Anyone");
                            d.can_upload = types::perm_from_string("No one");
                            d.can_delete = types::perm_from_string("No one");
                            vd.dirs.push(d);
                        }
                    }
                }
            }
            if (try req_files = body.get_array("files")) {
                for (sz i = 0; i < req_files.len(); i++) {
                    if (try obj = req_files.get_object(i)) {
                        String req_src = obj.get_string("src") ?? "";
                        bool exist = false;
                        foreach (&f : vd.files) if (f.src == req_src) { exist = true; break; }
                        if (!exist) {
                            String cname = fs_utils::sanitize_alias(obj.get_string("name") ?? "", tmem);
                            if (cname.len == 0) cname = "auto_name";
                            File_t f;
                            f.name = make_unique_vd_alias_locked(vd, cname);
                            f.src = req_src.copy(mem);
                            f.can_see = types::perm_from_string("Anyone");
                            f.can_download = types::perm_from_string("Anyone");
                            vd.files.push(f);
                        }
                    }
                }
            }
            break;
        }
    }

    config::write_config_locked();
    return send_status(c, 200)!;
}

fn http::Response*? handle_change_virtual_child(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    String type = body.get_string("type") ?? "";
    if (type != "dir" && type != "file") return send_status(c, 400, "Expect type")!;

    String vd_name = body.get_string("vd_name") ?? "";
    String req_name = fs_utils::sanitize_alias(body.get_string("name") ?? "", tmem);
    String req_src = body.get_string("src") ?? "";

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    foreach (&vd : config::config.vds) {
        if (vd.name == vd_name) {
            if (req_name.len == 0) return send_status(c, 400, "Name is empty")!;
            foreach (&d : vd.dirs) if (d.name == req_name && d.src != req_src) return send_status(c, 400, "Name already exists")!;
            foreach (&f : vd.files) if (f.name == req_name && f.src != req_src) return send_status(c, 400, "Name already exists")!;

            if (type == "dir") {
                foreach (&d : vd.dirs) {
                    if (d.src == req_src) {
                        if (d.name.len > 0) mem::free(d.name.ptr);
                        d.name = req_name.copy(mem);
                        if (try v = body.get("can_see")) { d.can_see.free(); d.can_see = types::perm_from_json(v, "No one"); }
                        if (try v = body.get("can_download")) { d.can_download.free(); d.can_download = types::perm_from_json(v, "No one"); }
                        if (try v = body.get("can_upload")) { d.can_upload.free(); d.can_upload = types::perm_from_json(v, "No one"); }
                        if (try v = body.get("can_delete")) { d.can_delete.free(); d.can_delete = types::perm_from_json(v, "No one"); }
                        break;
                    }
                }
            } else {
                foreach (&f : vd.files) {
                    if (f.src == req_src) {
                        if (f.name.len > 0) mem::free(f.name.ptr);
                        f.name = req_name.copy(mem);
                        if (try v = body.get("can_see")) { f.can_see.free(); f.can_see = types::perm_from_json(v, "No one"); }
                        if (try v = body.get("can_download")) { f.can_download.free(); f.can_download = types::perm_from_json(v, "No one"); }
                        break;
                    }
                }
            }
            break;
        }
    }

    config::write_config_locked();
    return send_status(c, 200)!;
}

fn http::Response*? handle_delete_virtual_child(http::Ctx* c) {
    if (!has_json_content_type(c)) return send_status(c, 415, "Unsupported Media Type")!;

    json::JsonValue? val = json::decode(tmem, c.body_text());
    if (catch val) return send_status(c, 400, "Invalid JSON")!;
    defer val.free();

    json::JsonObject? body = val.as_object();
    if (catch body) return send_status(c, 400, "Expected JSON object")!;

    String type = body.get_string("type") ?? "";
    if (type != "dir" && type != "file") return send_status(c, 400, "Expect type")!;

    String vd_name = body.get_string("vd_name") ?? "";
    String req_src = body.get_string("src") ?? "";

    config::config.mutex.lock();
    defer config::config.mutex.unlock();

    foreach (&vd : config::config.vds) {
        if (vd.name == vd_name) {
            if (type == "dir") {
                for (sz i = 0; i < vd.dirs.len(); ) {
                    if (vd.dirs[i].src == req_src) { vd.dirs[i].free(); vd.dirs.remove_at(i); } else { i++; }
                }
            } else {
                for (sz i = 0; i < vd.files.len(); ) {
                    if (vd.files[i].src == req_src) { vd.files[i].free(); vd.files.remove_at(i); } else { i++; }
                }
            }
        }
    }

    config::write_config_locked();
    return send_status(c, 200)!;
}
