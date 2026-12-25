module liliumfs::fs_utils;

import std::collections::list;
import std::core::dstring;
import std::sort;
import c::time;
import ext::io::dir;
import ext::io::stat;
import ext::io::cfile;

extern fn uint win_get_logical_drives() @cname("GetLogicalDrives") @if(env::WIN32);
extern fn uint win_get_module_file_name_w(void* hModule, Char16* lpFilename, uint nSize) @cname("GetModuleFileNameW") @if(env::WIN32);
extern fn sz posix_readlink(char* path, char* buf, sz bufsiz) @cname("readlink") @if(!env::WIN32);

String cached_app_dir = "";

fn String get_app_dir() {
    if (cached_app_dir.len > 0) return cached_app_dir;

    String full = "";
    $if env::WIN32:
        Char16[1024] wbuf;
        uint n = win_get_module_file_name_w(null, &wbuf[0], 1024);
        if (n > 0 && n < 1024) {
            if (try utf8 = string::from_utf16(mem, wbuf[0:n])) {
                full = utf8;
            }
        }
    $else
        char[1024] buf;
        sz n = posix_readlink("/proc/self/exe", &buf[0], 1023);
        if (n > 0) {
            full = ((String)buf[0:n]).copy(mem);
        }
    $endif

    if (full.len == 0) {
        cached_app_dir = ".".copy(mem);
        return cached_app_dir;
    }

    DString norm;
    norm.init(mem, full.len);
    foreach (c : full) {
        norm.append_char(c == '\\' ? '/' : c);
    }
    mem::free(full.ptr);

    String s = norm.str_view();
    sz last_slash = 0;
    for (sz i = s.len; i > 0; i--) {
        if (s[i - 1] == '/') {
            last_slash = i - 1;
            break;
        }
    }
    if (last_slash > 0) {
        cached_app_dir = s[0:last_slash].copy(mem);
    } else {
        cached_app_dir = ".".copy(mem);
    }
    norm.free();
    return cached_app_dir;
}

fn String app_path(String rel, Allocator alloc = tmem) {
    String base = get_app_dir();
    if (rel.len == 0) return base.copy(alloc);
    return string::format(alloc, "%s/%s", base, rel);
}

fn List{String} get_mounted_volumes(Allocator alloc = tmem) {
    List{String} list;
    list.init(alloc);
    $if env::WIN32:
        uint mask = win_get_logical_drives();
        for (int i = 0; i < 26; i++) {
            if ((mask & (1u << i)) != 0) {
                char[3] drive;
                drive[0] = (char)('A' + i);
                drive[1] = ':';
                drive[2] = 0;
                String s = ((String)drive[0:2]).copy(alloc);
                list.push(s);
            }
        }
    $else
        list.push("/".copy(alloc));
    $endif
    return list;
}

fn bool is_path_exist(String path) => stat::exists(path);
fn bool is_file(String path) => stat::is_file(path);
fn bool is_dir(String path) => stat::is_dir(path);

fn long get_file_size(String path) {
    return (long)(stat::size(path) ?? 0);
}

fn long get_file_mtime_unix(String path) {
    long ts = stat::last_modified(path) ?? 0;
    if (ts <= 0) return 0;
    $if env::WIN32:
        // ext::io::stat::last_modified on Win32 returns raw FILETIME (100-ns ticks since 1601-01-01)
        const long WIN_EPOCH_DIFF = 116444736000000000;
        if (ts > WIN_EPOCH_DIFF) {
            return (ts - WIN_EPOCH_DIFF) / 10000000;
        }
        return 0;
    $else
        return ts;
    $endif
}

fn String get_file_mtime_utc(String path, Allocator alloc = tmem) {
    long ts = get_file_mtime_unix(path);
    if (ts <= 0) return "";
    // Format as ISO-8601 UTC string
    c::time::TimeT t = (c::time::TimeT)ts;
    c::time::Tm* tm = c::time::gmtime(&t);
    if (tm == null) return "";
    return string::format(
        alloc,
        "%04d-%02d-%02dT%02d:%02d:%02dZ",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    );
}

fn String format_local_now(Allocator alloc = mem) {
    c::time::TimeT now = c::time::time(null);
    c::time::Tm* tm = c::time::localtime(&now);
    if (tm == null) return "1970-01-01 00:00:00".copy(alloc);
    return string::format(
        alloc,
        "%04d-%02d-%02d %02d:%02d:%02d",
        tm.tm_year + 1900,
        tm.tm_mon + 1,
        tm.tm_mday,
        tm.tm_hour,
        tm.tm_min,
        tm.tm_sec
    );
}

fn char ascii_lower(char c) @inline {
    return (c >= 'A' && c <= 'Z') ? (char)(c + 32) : c;
}

fn bool is_digit(char c) @inline {
    return c >= '0' && c <= '9';
}

// Case-insensitive natural sort comparator (matches QCollator numericMode=true)
fn int natural_cmp(String a, String b) {
    sz ia = 0;
    sz ib = 0;
    while (ia < a.len && ib < b.len) {
        if (is_digit(a[ia]) && is_digit(b[ib])) {
            // Skip leading zeros
            sz za = ia;
            while (za < a.len && a[za] == '0') za++;
            sz zb = ib;
            while (zb < b.len && b[zb] == '0') zb++;

            sz ea = za;
            while (ea < a.len && is_digit(a[ea])) ea++;
            sz eb = zb;
            while (eb < b.len && is_digit(b[eb])) eb++;

            sz la = ea - za;
            sz lb = eb - zb;
            if (la != lb) return la < lb ? -1 : 1;

            for (sz k = 0; k < la; k++) {
                if (a[za + k] != b[zb + k]) {
                    return a[za + k] < b[zb + k] ? -1 : 1;
                }
            }
            ia = ea;
            ib = eb;
        } else {
            char ca = ascii_lower(a[ia]);
            char cb = ascii_lower(b[ib]);
            if (ca != cb) return ca < cb ? -1 : 1;
            ia++;
            ib++;
        }
    }
    if (ia < a.len) return 1;
    if (ib < b.len) return -1;
    return 0;
}

fn String normalize_dir_for_list(String path, Allocator alloc = tmem) {
    DString d;
    d.init(alloc, path.len + 2);
    foreach (c : path) {
        d.append_char(c == '\\' ? '/' : c);
    }
    String s = d.str_view();
    if (s.len == 2 && s[1] == ':') {
        d.append_char('/');
    }
    return d.str_view();
}

fn List{String} get_directories(String path, Allocator alloc = tmem) {
    List{String} result;
    result.init(alloc);

    String norm = normalize_dir_for_list(path, tmem);
    List{String}? entries = dir::list_dir(tmem, norm);
    if (catch entries) return result;

    foreach (name : entries) {
        if (name == "." || name == "..") continue;
        String full = norm.ends_with("/")
            ? string::tformat("%s%s", norm, name)
            : string::tformat("%s/%s", norm, name);
        if (stat::is_dir(full)) {
            result.push(name.copy(alloc));
        }
    }
    sort::quicksort(&result, &natural_cmp);
    return result;
}

fn List{String} get_files(String path, Allocator alloc = tmem) {
    List{String} result;
    result.init(alloc);

    String norm = normalize_dir_for_list(path, tmem);
    List{String}? entries = dir::list_dir(tmem, norm);
    if (catch entries) return result;

    foreach (name : entries) {
        if (name == "." || name == "..") continue;
        String full = norm.ends_with("/")
            ? string::tformat("%s%s", norm, name)
            : string::tformat("%s/%s", norm, name);
        if (stat::is_file(full)) {
            result.push(name.copy(alloc));
        }
    }
    sort::quicksort(&result, &natural_cmp);
    return result;
}

fn long get_directory_size(String path) {
    long total = 0;
    String norm = normalize_dir_for_list(path, tmem);
    List{String}? entries = dir::list_dir(tmem, norm);
    if (catch entries) return 0;

    foreach (name : entries) {
        if (name == "." || name == "..") continue;
        String full = norm.ends_with("/")
            ? string::tformat("%s%s", norm, name)
            : string::tformat("%s/%s", norm, name);
        if (stat::is_file(full)) {
            total += (long)(stat::size(full) ?? 0);
        }
    }
    return total;
}

fn bool remove_file(String path) {
    if (catch cfile::remove(path)) return false;
    return true;
}

fn bool remove_directory_recursive(String path) {
    if (!stat::exists(path)) return true;
    if (!stat::is_dir(path)) return remove_file(path);

    List{String}? entries = dir::list_dir(mem, path);
    if (try entries) {
        defer {
            foreach (e : entries) mem::free(e.ptr);
            entries.free();
        }
        foreach (name : entries) {
            if (name == "." || name == "..") continue;
            String full = string::format(mem, "%s/%s", path, name);
            defer mem::free(full.ptr);
            if (stat::is_dir(full)) {
                if (!remove_directory_recursive(full)) return false;
            } else {
                if (!remove_file(full)) return false;
            }
        }
    }
    if (catch dir::remove_dir(path)) return false;
    return true;
}

fn bool make_directory(String path) {
    if (stat::exists(path)) return false;
    if (catch dir::make_dir(path)) return false;
    return true;
}

fn String get_mime_type(String path) {
    sz dot = path.len;
    for (sz i = path.len; i > 0; i--) {
        char c = path[i - 1];
        if (c == '/' || c == '\\') break;
        if (c == '.') {
            dot = i;
            break;
        }
    }
    if (dot >= path.len) return "application/octet-stream";
    String ext = path[dot..].to_lower_tcopy();

    switch (ext) {
        case "html": case "htm": return "text/html; charset=utf-8";
        case "css":  return "text/css; charset=utf-8";
        case "js": case "mjs": return "application/javascript; charset=utf-8";
        case "json": return "application/json; charset=utf-8";
        case "txt": case "log": case "md": case "c3": case "c": case "h": case "cpp": return "text/plain; charset=utf-8";
        case "xml":  return "application/xml; charset=utf-8";
        case "svg":  return "image/svg+xml";
        case "png":  return "image/png";
        case "jpg": case "jpeg": case "jfif": return "image/jpeg";
        case "gif":  return "image/gif";
        case "webp": return "image/webp";
        case "avif": return "image/avif";
        case "ico":  return "image/x-icon";
        case "bmp":  return "image/bmp";
        case "mp3":  return "audio/mpeg";
        case "wav":  return "audio/wav";
        case "ogg":  return "audio/ogg";
        case "flac": return "audio/flac";
        case "m4a":  return "audio/mp4";
        case "mp4":  return "video/mp4";
        case "webm": return "video/webm";
        case "mkv":  return "video/x-matroska";
        case "pdf":  return "application/pdf";
        case "zip":  return "application/zip";
        case "tar":  return "application/x-tar";
        case "gz":   return "application/gzip";
        case "wasm": return "application/wasm";
        case "woff": return "font/woff";
        case "woff2": return "font/woff2";
        case "ttf":  return "font/ttf";
        default:     return "application/octet-stream";
    }
}

fn int hex_digit(char c) @inline {
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    return -1;
}

fn String url_decode(String s, bool plus_as_space = false, Allocator alloc = tmem) {
    DString out;
    out.init(alloc, s.len);
    for (sz i = 0; i < s.len; i++) {
        char c = s[i];
        if (c == '%' && i + 2 < s.len) {
            int hi = hex_digit(s[i + 1]);
            int lo = hex_digit(s[i + 2]);
            if (hi >= 0 && lo >= 0) {
                out.append_char((char)((hi << 4) | lo));
                i += 2;
                continue;
            }
        } else if (plus_as_space && c == '+') {
            out.append_char(' ');
            continue;
        }
        out.append_char(c);
    }
    return out.str_view();
}

fn String url_encode(String s, Allocator alloc = tmem) {
    const char[16] HEX = "0123456789ABCDEF";
    DString out;
    out.init(alloc, s.len * 2);
    foreach (c : s) {
        bool safe = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
            || c == '-' || c == '_' || c == '.' || c == '~';
        if (safe) {
            out.append_char(c);
        } else {
            out.append_char('%');
            out.append_char(HEX[(c >> 4) & 0x0F]);
            out.append_char(HEX[c & 0x0F]);
        }
    }
    return out.str_view();
}

fn String sanitize_alias(String raw, Allocator alloc = tmem) {
    DString out;
    out.init(alloc, raw.len);
    foreach (c : raw) {
        if (c < 0x20 || c == '<' || c == '>' || c == ':' || c == '"'
            || c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
            continue;
        }
        out.append_char(c);
    }
    return out.str_view().trim().copy(alloc);
}

fn bool is_safe_relative_segment(String seg) {
    if (seg.len == 0 || seg == "." || seg == "..") return false;
    foreach (c : seg) {
        if (c == '/' || c == '\\' || c == 0) return false;
    }
    return true;
}

faultdef UNSAFE_PATH;

fn String? resolve_safe_under_root(String root_dir, String relative_path, Allocator alloc = tmem) {
    // Normalize relative path and validate every segment
    DString norm_rel;
    norm_rel.init(tmem, relative_path.len);
    foreach (c : relative_path) {
        norm_rel.append_char(c == '\\' ? '/' : c);
    }
    String rel = norm_rel.str_view();
    while (rel.starts_with("/")) rel = rel[1..];
    while (rel.ends_with("/")) rel = rel[0:rel.len - 1];

    DString clean_rel;
    clean_rel.init(tmem, rel.len);
    if (rel.len > 0) {
        String[] parts = rel.tsplit("/");
        bool first = true;
        foreach (seg : parts) {
            if (seg.len == 0) continue;
            if (!is_safe_relative_segment(seg)) return UNSAFE_PATH~;
            if (!first) clean_rel.append_char('/');
            clean_rel.append(seg);
            first = false;
        }
    }

    DString base;
    base.init(tmem, root_dir.len + 2);
    foreach (c : root_dir) {
        base.append_char(c == '\\' ? '/' : c);
    }
    String base_s = base.str_view();
    while (base_s.len > 1 && base_s.ends_with("/") && !(base_s.len == 3 && base_s[1] == ':')) {
        base_s = base_s[0:base_s.len - 1];
    }
    if (base_s.len == 2 && base_s[1] == ':') {
        base_s = string::tformat("%s/", base_s);
    }

    if (clean_rel.len() == 0) {
        return base_s.copy(alloc);
    }

    if (base_s.ends_with("/")) {
        return string::format(alloc, "%s%s", base_s, clean_rel.str_view());
    }
    return string::format(alloc, "%s/%s", base_s, clean_rel.str_view());
}

fn String make_unique_filename(String dir_path, String original_name, Allocator alloc = tmem) {
    String candidate = original_name;
    String full = string::tformat("%s/%s", dir_path, candidate);
    if (!stat::exists(full)) return candidate.copy(alloc);

    // Split base and ext
    String base = original_name;
    String ext = "";
    for (sz i = original_name.len; i > 0; i--) {
        if (original_name[i - 1] == '.') {
            base = original_name[0:i - 1];
            ext = original_name[i - 1..];
            break;
        }
    }

    ulong counter = 1;
    while (true) {
        candidate = string::tformat("%s (%d)%s", base, counter, ext);
        full = string::tformat("%s/%s", dir_path, candidate);
        if (!stat::exists(full)) return candidate.copy(alloc);
        counter++;
    }
}

fn bool is_valid_username(String s) {
    if (s.len < 3) return false;
    foreach (c : s) {
        bool ok = (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_';
        if (!ok) return false;
    }
    return true;
}

fn bool is_valid_password(String s) {
    if (s.len < 6) return false;
    foreach (c : s) {
        if (c < 0x20 || c > 0x7E) return false;
    }
    return true;
}

fn String path_basename(String path) {
    String s = path;
    while (s.len > 0 && (s[s.len - 1] == '/' || s[s.len - 1] == '\\')) {
        s = s[0:s.len - 1];
    }
    for (sz i = s.len; i > 0; i--) {
        if (s[i - 1] == '/' || s[i - 1] == '\\') {
            return s[i..];
        }
    }
    return s;
}
