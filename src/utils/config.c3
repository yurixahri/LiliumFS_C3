module liliumfs::config;

import std::io;
import std::io::file;
import std::thread;
import std::collections::list;
import std::core::dstring;
import ext::encoding::json;
import ext::io::cfile;
import ext::io::stat;
import liliumfs::types;
import liliumfs::bcrypt;
import liliumfs::fs_utils;

struct Config_t {
    ushort port;
    String encryption_key;
    List{Account_t} accounts;
    List{Directory_t} dirs;
    List{File_t} files;
    List{Vd_t} vds;

    thread::RecursiveMutex mutex;
    bool initialized;
}

Config_t config;

fn void init_config_mutex() {
    if (config.initialized) return;
    config.mutex.init()!!;
    config.accounts.init(mem);
    config.dirs.init(mem);
    config.files.init(mem);
    config.vds.init(mem);
    config.port = 9090;
    config.encryption_key = "";
    config.initialized = true;
}

// Caller MUST hold config.mutex!
fn bool write_config_locked() {
    DString out;
    out.init(mem, 1024);
    defer out.free();

    out.appendf(`{"port":%d,"encryption_key":`, (int)config.port);
    types::json_append_escaped(&out, config.encryption_key);

    out.append(`,"accounts":[`);
    foreach (i, &a : config.accounts) {
        if (i > 0) out.append_char(',');
        a.append_json(&out);
    }

    out.append(`],"dirs":[`);
    foreach (i, &d : config.dirs) {
        if (i > 0) out.append_char(',');
        d.append_json(&out);
    }

    out.append(`],"files":[`);
    foreach (i, &f : config.files) {
        if (i > 0) out.append_char(',');
        f.append_json(&out);
    }

    out.append(`],"vds":[`);
    foreach (i, &vd : config.vds) {
        if (i > 0) out.append_char(',');
        vd.append_json(&out);
    }
    out.append("]}\n");

    String tmp_path = fs_utils::app_path("config.json.tmp", tmem);
    String final_path = fs_utils::app_path("config.json", tmem);

    if (catch file::save(tmp_path, (char[])out.str_view())) {
        return false;
    }

    // Atomic replace on POSIX; remove+rename on Windows
    $if env::WIN32:
        if (stat::exists(final_path)) {
            (void)cfile::remove(final_path);
        }
    $endif

    if (catch cfile::rename(tmp_path, final_path)) {
        (void)cfile::remove(tmp_path);
        return false;
    }

    return true;
}

fn bool write_config() {
    config.mutex.lock();
    defer config.mutex.unlock();
    return write_config_locked();
}

fn Permission parse_perm_field(json::JsonObject obj, String key, String fallback) @local {
    if (try v = obj.get(key)) {
        return types::perm_from_json(v, fallback);
    }
    return types::perm_from_string(fallback);
}

fn Directory_t parse_dir_obj(json::JsonObject obj) @local {
    Directory_t d;
    d.src = (obj.get_string("src") ?? "").copy(mem);
    d.name = (obj.get_string("name") ?? "").copy(mem);
    d.can_see = parse_perm_field(obj, "can_see", "Anyone");
    d.can_download = parse_perm_field(obj, "can_download", "Anyone");
    d.can_upload = parse_perm_field(obj, "can_upload", "No one");
    d.can_delete = parse_perm_field(obj, "can_delete", "No one");
    return d;
}

fn File_t parse_file_obj(json::JsonObject obj) @local {
    File_t f;
    f.src = (obj.get_string("src") ?? "").copy(mem);
    f.name = (obj.get_string("name") ?? "").copy(mem);
    f.can_see = parse_perm_field(obj, "can_see", "Anyone");
    f.can_download = parse_perm_field(obj, "can_download", "Anyone");
    return f;
}

fn bool load_config() {
    init_config_mutex();
    config.mutex.lock();
    defer config.mutex.unlock();

    String path = fs_utils::app_path("config.json", tmem);
    if (!stat::exists(path)) {
        io::printn("[WARN] Couldn't find config.json, creating default config");
        config.port = 9090;
        config.encryption_key = bcrypt::generate_salt(mem);
        return write_config_locked();
    }

    char[]? raw = file::load(mem, path);
    if (catch err = raw) {
        io::printfn("[ERROR] Couldn't open config.json: %s", err);
        return false;
    }
    defer mem::free(raw.ptr);

    json::JsonValue? root_val = json::decode(tmem, (String)raw);
    if (catch err = root_val) {
        io::printfn("[ERROR] Invalid config.json: %s", err);
        return false;
    }

    json::JsonObject? root = root_val.as_object();
    if (catch root) return false;

    long p = root.get_int("port") ?? 9090;
    config.port = (p >= 1 && p <= 65535) ? (ushort)p : 9090;

    String key = root.get_string("encryption_key") ?? "";
    if (key.len == 0) {
        config.encryption_key = bcrypt::generate_salt(mem);
    } else {
        config.encryption_key = key.copy(mem);
    }

    if (try dirs = root.get_array("dirs")) {
        for (sz i = 0; i < dirs.len(); i++) {
            if (try obj = dirs.get_object(i)) {
                config.dirs.push(parse_dir_obj(obj));
            }
        }
    }

    if (try files = root.get_array("files")) {
        for (sz i = 0; i < files.len(); i++) {
            if (try obj = files.get_object(i)) {
                config.files.push(parse_file_obj(obj));
            }
        }
    }

    if (try vds = root.get_array("vds")) {
        for (sz i = 0; i < vds.len(); i++) {
            if (try obj = vds.get_object(i)) {
                Vd_t vd;
                vd.name = (obj.get_string("name") ?? "").copy(mem);
                vd.dirs.init(mem);
                vd.files.init(mem);

                vd.can_see = parse_perm_field(obj, "can_see", "Anyone");
                vd.can_download = parse_perm_field(obj, "can_download", "Anyone");

                if (try vd_dirs = obj.get_array("dirs")) {
                    for (sz j = 0; j < vd_dirs.len(); j++) {
                        if (try dobj = vd_dirs.get_object(j)) vd.dirs.push(parse_dir_obj(dobj));
                    }
                }
                if (try vd_files = obj.get_array("files")) {
                    for (sz j = 0; j < vd_files.len(); j++) {
                        if (try fobj = vd_files.get_object(j)) vd.files.push(parse_file_obj(fobj));
                    }
                }
                config.vds.push(vd);
            }
        }
    }

    if (try accs = root.get_array("accounts")) {
        for (sz i = 0; i < accs.len(); i++) {
            if (try obj = accs.get_object(i)) {
                Account_t a;
                a.username = (obj.get_string("username") ?? "").copy(mem);
                a.password = (obj.get_string("password") ?? "").copy(mem);
                a.is_admin = obj.get_bool("is_admin") ?? false;
                config.accounts.push(a);
            }
        }
    }

    return write_config_locked();
}

// Thread-safe copy of encryption_key (releases mutex before slow bcrypt!)
fn String get_encryption_key_copy(Allocator alloc = mem) {
    config.mutex.lock();
    defer config.mutex.unlock();
    return config.encryption_key.copy(alloc);
}
