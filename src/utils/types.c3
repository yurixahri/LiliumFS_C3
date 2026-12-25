module liliumfs::types;

import std::collections::list;
import std::core::dstring;
import ext::encoding::json;

enum PermKind {
    PERM_STRING, // "Anyone", "No one", "Any account"
    PERM_LIST,   // explicit list of usernames
}

struct Permission {
    PermKind kind;
    String mode;           // used when kind == PERM_STRING
    List{String} accounts; // used when kind == PERM_LIST
}

fn Permission perm_from_string(String mode) {
    Permission p;
    p.kind = PERM_STRING;
    p.mode = mode.copy(mem);
    p.accounts.init(mem);
    return p;
}

fn Permission perm_clone(Permission* src) {
    Permission p;
    p.kind = src.kind;
    p.mode = src.mode.len > 0 ? src.mode.copy(mem) : "";
    p.accounts.init(mem);
    foreach (a : src.accounts) {
        p.accounts.push(a.copy(mem));
    }
    return p;
}

fn void Permission.free(&self) {
    if (self.mode.len > 0) {
        mem::free(self.mode.ptr);
        self.mode = "";
    }
    foreach (a : self.accounts) {
        if (a.len > 0) mem::free(a.ptr);
    }
    self.accounts.free();
}

fn Permission perm_from_json(json::JsonValue val, String fallback = "Anyone") {
    if (val.is_string()) {
        if (try s = val.as_string()) {
            return perm_from_string(s);
        }
    }
    if (val.is_array()) {
        if (try arr = val.as_array()) {
            Permission p;
            p.kind = PERM_LIST;
            p.mode = "";
            p.accounts.init(mem);
            for (sz i = 0; i < arr.len(); i++) {
                if (try s = arr.get_string(i)) {
                    p.accounts.push(s.copy(mem));
                }
            }
            return p;
        }
    }
    return perm_from_string(fallback);
}

fn void json_append_escaped(DString* out, String s) {
    out.append_char('"');
    foreach (c : s) {
        switch (c) {
            case '"':  out.append("\\\"");
            case '\\': out.append("\\\\");
            case '\b': out.append("\\b");
            case '\f': out.append("\\f");
            case '\n': out.append("\\n");
            case '\r': out.append("\\r");
            case '\t': out.append("\\t");
            default:
                if (c < 0x20) {
                    out.appendf("\\u%04x", (uint)c);
                } else {
                    out.append_char(c);
                }
        }
    }
    out.append_char('"');
}

fn void Permission.append_json(&self, DString* out) {
    if (self.kind == PERM_LIST) {
        out.append_char('[');
        foreach (i, a : self.accounts) {
            if (i > 0) out.append_char(',');
            json_append_escaped(out, a);
        }
        out.append_char(']');
    } else {
        json_append_escaped(out, self.mode.len > 0 ? self.mode : "No one");
    }
}

struct Directory_t {
    String src;
    String name;
    Permission can_see;
    Permission can_download;
    Permission can_upload;
    Permission can_delete;
    String time;
}

fn void Directory_t.free(&self) {
    if (self.src.len > 0) mem::free(self.src.ptr);
    if (self.name.len > 0) mem::free(self.name.ptr);
    if (self.time.len > 0) mem::free(self.time.ptr);
    self.can_see.free();
    self.can_download.free();
    self.can_upload.free();
    self.can_delete.free();
    *self = {};
}

fn void Directory_t.append_json(&self, DString* out) {
    out.append(`{"src":`);
    json_append_escaped(out, self.src);
    out.append(`,"name":`);
    json_append_escaped(out, self.name);
    out.append(`,"can_see":`);
    self.can_see.append_json(out);
    out.append(`,"can_download":`);
    self.can_download.append_json(out);
    out.append(`,"can_upload":`);
    self.can_upload.append_json(out);
    out.append(`,"can_delete":`);
    self.can_delete.append_json(out);
    out.append_char('}');
}

struct File_t {
    String src;
    String name;
    Permission can_see;
    Permission can_download;
    String time;
    long size;
}

fn void File_t.free(&self) {
    if (self.src.len > 0) mem::free(self.src.ptr);
    if (self.name.len > 0) mem::free(self.name.ptr);
    if (self.time.len > 0) mem::free(self.time.ptr);
    self.can_see.free();
    self.can_download.free();
    *self = {};
}

fn void File_t.append_json(&self, DString* out) {
    out.append(`{"src":`);
    json_append_escaped(out, self.src);
    out.append(`,"name":`);
    json_append_escaped(out, self.name);
    out.append(`,"can_see":`);
    self.can_see.append_json(out);
    out.append(`,"can_download":`);
    self.can_download.append_json(out);
    out.append_char('}');
}

struct Vd_t {
    String name;
    List{Directory_t} dirs;
    List{File_t} files;
    Permission can_see;
    Permission can_download;
}

fn void Vd_t.free(&self) {
    if (self.name.len > 0) mem::free(self.name.ptr);
    foreach (&d : self.dirs) d.free();
    self.dirs.free();
    foreach (&f : self.files) f.free();
    self.files.free();
    self.can_see.free();
    self.can_download.free();
    *self = {};
}

fn void Vd_t.append_json(&self, DString* out) {
    out.append(`{"name":`);
    json_append_escaped(out, self.name);
    out.append(`,"dirs":[`);
    foreach (i, &d : self.dirs) {
        if (i > 0) out.append_char(',');
        d.append_json(out);
    }
    out.append(`],"files":[`);
    foreach (i, &f : self.files) {
        if (i > 0) out.append_char(',');
        f.append_json(out);
    }
    out.append(`],"can_see":`);
    self.can_see.append_json(out);
    out.append(`,"can_download":`);
    self.can_download.append_json(out);
    out.append_char('}');
}

struct Account_t {
    String username;
    String password;
    bool is_admin;
}

fn void Account_t.free(&self) {
    if (self.username.len > 0) mem::free(self.username.ptr);
    if (self.password.len > 0) mem::free(self.password.ptr);
    *self = {};
}

fn void Account_t.append_json(&self, DString* out) {
    out.append(`{"username":`);
    json_append_escaped(out, self.username);
    out.append(`,"password":`);
    json_append_escaped(out, self.password);
    out.append(`,"is_admin":`);
    out.append(self.is_admin ? "true" : "false");
    out.append_char('}');
}

fn void Account_t.append_client_json(&self, DString* out) {
    out.append(`{"username":`);
    json_append_escaped(out, self.username);
    out.append(`,"is_admin":`);
    out.append(self.is_admin ? "true" : "false");
    out.append_char('}');
}
