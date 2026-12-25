module liliumfs::tar;

import std::collections::list;
import c::string;
import c::stdio;
import ext::aio;
import ext::aio::http;
import ext::io::stat;
import ext::io::dir;
import liliumfs::monitor;
import liliumfs::fs_utils;

struct TarEntry {
    String rel_name;
    String abs_path;
}

struct TarStreamArg {
    List{TarEntry} entries;
    ulong transfer_id;
}

fn void TarStreamArg.free(&self) {
    foreach (&e : self.entries) {
        if (e.rel_name.len > 0) mem::free(e.rel_name.ptr);
        if (e.abs_path.len > 0) mem::free(e.abs_path.ptr);
    }
    self.entries.free();
    mem::free(self);
}

fn void write_octal(char* dst, sz width, ulong val) @local {
    char[32] tmp;
    int n = stdio::snprintf(&tmp[0], 32, "%0*llo", (int)(width - 1), (CULongLong)val);
    if (n < 0) return;
    sz copy_len = (sz)n < width - 1 ? (sz)n : width - 1;
    string::memcpy(dst, &tmp[0], copy_len);
    dst[width - 1] = 0;
}

fn void build_ustar_header(char[512]* hdr, String rel_name, ulong size, ulong mtime, bool is_dir) @local {
    string::memset(hdr, 0, 512);

    // Split into prefix (155) + name (100) if longer than 100 chars
    String name_part = rel_name;
    String prefix_part = "";
    if (rel_name.len > 100) {
        sz split = rel_name.len - 100;
        for (sz i = split; i < rel_name.len; i++) {
            if (rel_name[i] == '/' && i <= 155) {
                prefix_part = rel_name[0:i];
                name_part = rel_name[i + 1..];
                break;
            }
        }
    }

    sz nlen = name_part.len > 100 ? 100 : name_part.len;
    if (nlen > 0) string::memcpy(&(*hdr)[0], name_part.ptr, nlen);

    write_octal(&(*hdr)[100], 8, is_dir ? 0o755 : 0o644); // mode
    write_octal(&(*hdr)[108], 8, 0);                       // uid
    write_octal(&(*hdr)[116], 8, 0);                       // gid
    write_octal(&(*hdr)[124], 12, is_dir ? 0 : size);      // size
    write_octal(&(*hdr)[136], 12, mtime);                  // mtime

    // Checksum placeholder = 8 spaces
    string::memset(&(*hdr)[148], ' ', 8);

    (*hdr)[156] = is_dir ? '5' : '0';                      // typeflag
    string::memcpy(&(*hdr)[257], "ustar", 6);              // magic
    (*hdr)[263] = '0';                                     // version
    (*hdr)[264] = '0';

    if (prefix_part.len > 0) {
        sz plen = prefix_part.len > 155 ? 155 : prefix_part.len;
        string::memcpy(&(*hdr)[345], prefix_part.ptr, plen);
    }

    ulong csum = 0;
    for (int i = 0; i < 512; i++) csum += (ulong)(*hdr)[i];
    write_octal(&(*hdr)[148], 7, csum);
    (*hdr)[155] = ' ';
}

fn void? write_tar_entry_recursive(aio::Stream* stream, String rel_name, String abs_path, ulong transfer_id) @local {
    if (!stat::exists(abs_path)) return;

    ulong mtime = (ulong)fs_utils::get_file_mtime_unix(abs_path);

    if (stat::is_dir(abs_path)) {
        String dir_rel = rel_name.ends_with("/") ? rel_name : string::tformat("%s/", rel_name);
        char[512] hdr;
        build_ustar_header(&hdr, dir_rel, 0, mtime, true);
        http::write_chunk(stream, hdr[..])!;
        monitor::update_transfer(transfer_id, 512);

        List{String}? children = dir::list_dir(mem, abs_path);
        if (catch children) return;
        defer {
            foreach (c : children) mem::free(c.ptr);
            children.free();
        }

        foreach (child : children) {
            if (child == "." || child == "..") continue;
            String child_rel = string::format(mem, "%s%s", dir_rel, child);
            String child_abs = string::format(mem, "%s/%s", abs_path, child);
            defer {
                mem::free(child_rel.ptr);
                mem::free(child_abs.ptr);
            }
            write_tar_entry_recursive(stream, child_rel, child_abs, transfer_id)!;
        }
        return;
    }

    if (stat::is_file(abs_path)) {
        ulong fsize = (ulong)(stat::size(abs_path) ?? 0);
        aio::File*? f = aio::file_open(abs_path, "rb");
        if (catch f) return;
        defer f.free();

        char[512] hdr;
        build_ustar_header(&hdr, rel_name, fsize, mtime, false);
        http::write_chunk(stream, hdr[..])!;
        monitor::update_transfer(transfer_id, 512);

        char[] buf = mem::alloc_array(char, 65536);
        defer mem::free(buf.ptr);

        ulong remaining = fsize;
        while (remaining > 0) {
            sz want = remaining > 65536 ? 65536 : (sz)remaining;
            sz n = f.read(buf[0:want])!;
            if (n == 0) break;
            http::write_chunk(stream, buf[0:n])!;
            monitor::update_transfer(transfer_id, (long)n);
            remaining -= (ulong)n;
        }

        // Pad to 512-byte boundary
        ulong pad = (512 - (fsize % 512)) % 512;
        if (pad > 0) {
            char[512] zeros;
            string::memset(&zeros[0], 0, (sz)pad);
            http::write_chunk(stream, zeros[0:(sz)pad])!;
            monitor::update_transfer(transfer_id, (long)pad);
        }
    }
}

fn void? tar_stream_writer(aio::Stream* stream, void* v_arg) {
    TarStreamArg* arg = (TarStreamArg*)v_arg;
    defer {
        monitor::end_transfer(arg.transfer_id);
        arg.free();
    }

    foreach (&e : arg.entries) {
        write_tar_entry_recursive(stream, e.rel_name, e.abs_path, arg.transfer_id)!;
    }

    // Two 512-byte zero blocks mark end-of-archive
    char[1024] eof_blocks;
    string::memset(&eof_blocks[0], 0, 1024);
    http::write_chunk(stream, eof_blocks[..])!;
    monitor::update_transfer(arg.transfer_id, 1024);
}
