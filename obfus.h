#pragma once

#include <cstddef>
#include <cstdint>
#include <array>
#include <utility>

namespace obfus {

// Compile-time RC4 key schedule (256-byte S-box)
template<size_t KeyLen>
constexpr std::array<uint8_t, 256> rc4_ksa(const uint8_t(&key)[KeyLen]) {
    std::array<uint8_t, 256> s{};
    for (size_t i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
    uint8_t j = 0;
    for (size_t i = 0; i < 256; ++i) {
        j += s[i] + key[i % KeyLen];
        auto tmp = s[i]; s[i] = s[j]; s[j] = tmp;
    }
    return s;
}

template<size_t KeyLen>
constexpr std::array<uint8_t, 256> rc4_ksa(const std::array<uint8_t, KeyLen>& key) {
    std::array<uint8_t, 256> s{};
    for (size_t i = 0; i < 256; ++i) s[i] = static_cast<uint8_t>(i);
    uint8_t j = 0;
    for (size_t i = 0; i < 256; ++i) {
        j += s[i] + key[i % KeyLen];
        auto tmp = s[i]; s[i] = s[j]; s[j] = tmp;
    }
    return s;
}

// Compile-time RC4 encryption
template<size_t N, size_t KeyLen>
constexpr std::array<uint8_t, N - 1> rc4_encrypt(const char(&str)[N], const uint8_t(&key)[KeyLen]) {
    auto s = rc4_ksa(key);
    std::array<uint8_t, N - 1> out{};
    uint8_t i = 0, j = 0;
    for (size_t k = 0; k < N - 1; ++k) {
        i++; j += s[i];
        auto tmp = s[i]; s[i] = s[j]; s[j] = tmp;
        out[k] = str[k] ^ s[(s[i] + s[j]) & 0xFF];
    }
    return out;
}

template<size_t N, size_t KeyLen>
constexpr std::array<uint8_t, N - 1> rc4_encrypt(const char(&str)[N], const std::array<uint8_t, KeyLen>& key) {
    auto s = rc4_ksa(key);
    std::array<uint8_t, N - 1> out{};
    uint8_t i = 0, j = 0;
    for (size_t k = 0; k < N - 1; ++k) {
        i++; j += s[i];
        auto tmp = s[i]; s[i] = s[j]; s[j] = tmp;
        out[k] = str[k] ^ s[(s[i] + s[j]) & 0xFF];
    }
    return out;
}

// FNV-1a hash
constexpr uint64_t fnv1a(const char* str, size_t len, uint64_t h = 14695981039346656037ULL) {
    return len ? fnv1a(str + 1, len - 1, (h ^ *str) * 1099511628211ULL) : h;
}

template<size_t N>
constexpr uint64_t hash_str(const char(&str)[N]) { return fnv1a(str, N - 1); }

// Key expansion: seed + hash -> 16-byte key
constexpr std::array<uint8_t, 16> expand_key(uint64_t seed, uint64_t hash) {
    std::array<uint8_t, 16> k{};
    uint64_t a = seed ^ hash;
    uint64_t b = seed * 0x9E3779B97F4A7C15ULL + hash;
    for (int i = 0; i < 8; ++i) {
        k[i] = static_cast<uint8_t>(a >> (i * 8));
        k[i + 8] = static_cast<uint8_t>(b >> (i * 8));
    }
    return k;
}

// ============================================================
// Obfuscated string holder
// ============================================================
template<size_t N>
struct ObfStr {
    std::array<uint8_t, N> data;
    std::array<uint8_t, 16> key;
    
    constexpr ObfStr(const std::array<uint8_t, N>& d, const std::array<uint8_t, 16>& k) : data(d), key(k) {}
    
    const char* decrypt() const {
        static thread_local char buf[N + 1];
        auto s = rc4_ksa(key);
        uint8_t i = 0, j = 0;
        for (size_t k = 0; k < N; ++k) {
            i++; j += s[i];
            auto tmp = s[i]; s[i] = s[j]; s[j] = tmp;
            buf[k] = data[k] ^ s[(s[i] + s[j]) & 0xFF];
        }
        buf[N] = 0;
        return buf;
    }
    operator const char*() const { return decrypt(); }
};

// ============================================================
// Fragmented string (string stacking)
// ============================================================
template<size_t N, size_t Parts>
struct FragStr {
    static_assert(Parts > 0 && Parts <= N);
    static constexpr size_t sz = N / Parts + (N % Parts != 0);
    std::array<std::array<uint8_t, sz>, Parts> parts;
    std::array<std::array<uint8_t, 16>, Parts> keys;
    std::array<uint8_t, Parts> lens;
    
    constexpr FragStr(const char(&str)[N + 1], uint64_t seed = 0) {
        size_t p = 0, base = N / Parts, rem = N % Parts;
        uint64_t h = hash_str(str);
        for (size_t i = 0; i < Parts; ++i) {
            size_t l = base + (i < rem);
            lens[i] = static_cast<uint8_t>(l);
            keys[i] = expand_key(seed, h ^ (i + 1));
            auto s = rc4_ksa(keys[i]);
            uint8_t x = 0, y = 0;
            for (size_t k = 0; k < l; ++k) {
                x++; y += s[x];
                auto tmp = s[x]; s[x] = s[y]; s[y] = tmp;
                parts[i][k] = str[p + k] ^ s[(s[x] + s[y]) & 0xFF];
            }
            p += l;
        }
    }
    
    const char* decrypt() const {
        static thread_local char buf[256];
        size_t p = 0;
        for (size_t i = 0; i < Parts; ++i) {
            size_t l = lens[i];
            auto s = rc4_ksa(keys[i]);
            uint8_t x = 0, y = 0;
            for (size_t k = 0; k < l; ++k) {
                x++; y += s[x];
                auto tmp = s[x]; s[x] = s[y]; s[y] = tmp;
                buf[p + k] = parts[i][k] ^ s[(s[x] + s[y]) & 0xFF];
            }
            p += l;
        }
        buf[p] = 0;
        return buf;
    }
    operator const char*() const { return decrypt(); }
};

// ============================================================
// Stacked strings - runtime construction, fixed capacity
// ============================================================
template<size_t MaxStrings, size_t TotalLen>
class StackedStrings {
    std::array<uint8_t, TotalLen> blob_;
    std::array<uint16_t, MaxStrings> off_;
    std::array<uint16_t, MaxStrings> len_;
    std::array<std::array<uint8_t, 16>, MaxStrings> keys_;
    size_t count_ = 0;

public:
    constexpr StackedStrings() = default;

    // Add string at runtime (from macro expansion)
    constexpr bool push(const char* str, size_t len, uint64_t seed = 0) {
        if (count_ >= MaxStrings) return false;
        if (len == 0) return false;
        size_t offset = 0;
        if (count_ > 0) {
            offset = off_[count_ - 1] + len_[count_ - 1];
        }
        if (offset + len > TotalLen) return false;
        
        off_[count_] = static_cast<uint16_t>(offset);
        len_[count_] = static_cast<uint16_t>(len);
        keys_[count_] = expand_key(seed, fnv1a(str, len));
        
        auto rc4 = rc4_ksa(keys_[count_]);
        uint8_t x = 0, y = 0;
        for (size_t k = 0; k < len; ++k) {
            x++; y += rc4[x];
            auto tmp = rc4[x]; rc4[x] = rc4[y]; rc4[y] = tmp;
            blob_[offset + k] = str[k] ^ rc4[(rc4[x] + rc4[y]) & 0xFF];
        }
        ++count_;
        return true;
    }

    // Runtime get - reconstructs string
    const char* get(size_t idx) const {
        if (idx >= count_) return nullptr;
        static thread_local char buf[256];
        size_t o = off_[idx], l = len_[idx];
        if (l >= 256) return nullptr;
        
        auto rc4 = rc4_ksa(keys_[idx]);
        uint8_t x = 0, y = 0;
        for (size_t k = 0; k < l; ++k) {
            x++; y += rc4[x];
            auto tmp = rc4[x]; rc4[x] = rc4[y]; rc4[y] = tmp;
            buf[k] = blob_[o + k] ^ rc4[(rc4[x] + rc4[y]) & 0xFF];
        }
        buf[l] = 0;
        return buf;
    }

    constexpr size_t count() const { return count_; }
    constexpr size_t capacity() const { return MaxStrings; }
};

// ============================================================
// Macros
// ============================================================
#define OBFS(s) [](){ constexpr auto k = obfus::expand_key(0, obfus::hash_str(s)); constexpr auto e = obfus::rc4_encrypt(s, k); static const obfus::ObfStr<sizeof(s)-1> o{e,k}; return o; }()
#define OBFS_S(s, sd) [](){ constexpr auto k = obfus::expand_key(sd, obfus::hash_str(s)); constexpr auto e = obfus::rc4_encrypt(s, k); static const obfus::ObfStr<sizeof(s)-1> o{e,k}; return o; }()
#define OBFS_F(s, n) [](){ static const obfus::FragStr<sizeof(s)-1,n> f(s); return f; }()
#define OBFS_FS(s, n, sd) [](){ static const obfus::FragStr<sizeof(s)-1,n> f(s,sd); return f; }()

// Stacked strings macro - uses initializer_list
#define OBFS_STACK(...) \
    []() { \
        obfus::StackedStrings<16, 512> stk; \
        const char* arr[] = {__VA_ARGS__}; \
        for (size_t i = 0; i < sizeof(arr)/sizeof(arr[0]); ++i) { \
            size_t len = 0; \
            while (arr[i][len]) ++len; \
            stk.push(arr[i], len); \
        } \
        return stk; \
    }()

} // namespace obfus
