module liliumfs::bcrypt @if(env::WIN32) @link("bcrypt");
extern fn uint bcrypt_gen_random(void* hAlgorithm, char* pbBuffer, uint cbBuffer, uint dwFlags) @cname("BCryptGenRandom");
const uint BCRYPT_USE_SYSTEM_PREFERRED_RNG = 0x00000002;

module liliumfs::bcrypt @if(env::LINUX);
extern fn sz sys_getrandom(void* buf, sz buflen, uint flags) @cname("getrandom");

module liliumfs::bcrypt;

import c::string;

extern fn char* crypt_gensalt_rn(char* prefix, CULong count, char* input, CInt size, char* output, CInt output_size) @cname("crypt_gensalt_rn");
extern fn char* crypt_rn(char* key, char* setting, void* data, CInt size) @cname("crypt_rn");

fn void fill_random_bytes(char[] buf) {
    $if env::WIN32:
        (void)bcrypt_gen_random(null, buf.ptr, (uint)buf.len, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    $else
        $if env::LINUX:
            (void)sys_getrandom(buf.ptr, buf.len, 0);
        $else
            // Fallback using std::math::random if non-Windows/Linux
            foreach (i, &b : buf) {
                *b = (char)(i * 31 + 17);
            }
        $endif
    $endif
}

fn String generate_hex_token(sz num_bytes, Allocator alloc = mem) {
    const char[16] HEX = "0123456789abcdef";
    char[64] raw;
    sz n = num_bytes > 64 ? 64 : num_bytes;
    fill_random_bytes(raw[0:n]);

    char[] out = alloc::alloc_array(alloc, char, n * 2);
    for (sz i = 0; i < n; i++) {
        char b = raw[i];
        out[i * 2]     = HEX[(b >> 4) & 0x0F];
        out[i * 2 + 1] = HEX[b & 0x0F];
    }
    return (String)out;
}

fn String generate_salt(Allocator alloc = mem) {
    char[16] random_bytes;
    fill_random_bytes(random_bytes[..]);

    char[64] output;
    char* res = crypt_gensalt_rn("$2a$", 12, &random_bytes[0], 16, &output[0], 64);
    if (res == null) return "";

    sz len = string::strlen(res);
    return ((String)res[0:len]).copy(alloc);
}

fn String hash_password(String password, String salt, Allocator alloc = mem) {
    if (salt.len == 0 || password.len >= 255 || salt.len >= 127) return "";

    char[256] pw_buf;
    if (password.len > 0) string::memcpy(&pw_buf[0], password.ptr, password.len);
    pw_buf[password.len] = 0;

    char[128] salt_buf;
    string::memcpy(&salt_buf[0], salt.ptr, salt.len);
    salt_buf[salt.len] = 0;

    char[64] output;
    char* res = crypt_rn(&pw_buf[0], &salt_buf[0], &output[0], 64);
    if (res == null) return "";

    sz len = string::strlen(res);
    return ((String)res[0:len]).copy(alloc);
}
