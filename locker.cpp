#include <jni.h>
#include <string>
#include <vector>
#include <cstdint>
#include <array>

namespace {

// Мастер-ключ и соль (можешь поменять байты на свои)
constexpr std::array<uint8_t, 12> kMasterKey = {
    0x7A, 0x19, 0xE4, 0x52, 0x9B, 0x31, 0xC8, 0x64, 0x2F, 0x8D, 0x47, 0xB5
};
constexpr uint32_t kSeed = 0x5A17C39Du;

// Зашифрованный пароль (сгенерирован тем же алгоритмом)
constexpr const char* kEncryptedBlob = "9pQ7mX2vL8kR4wT1nB6yZ0cH";

inline uint32_t rotl32(uint32_t x, int r) {
    r &= 31;
    return (x << r) | (x >> (32 - r));
}

// Строим S-box 256 байт (Fisher-Yates на базе PRNG)
std::array<uint8_t, 256> buildSBox() {
    std::array<uint8_t, 256> sbox{};
    for (int i = 0; i < 256; ++i) {
        sbox[i] = static_cast<uint8_t>(i);
    }

    uint32_t rng = kSeed;
    for (size_t i = 0; i < kMasterKey.size(); ++i) {
        rng = rotl32(rng ^ kMasterKey[i], 5) ^ (0x9E3779B9u + static_cast<uint32_t>(i));
    }

    for (int i = 255; i > 0; --i) {
        rng ^= rng << 13;
        rng ^= rng >> 17;
        rng ^= rng << 5;
        int j = static_cast<int>(rng % static_cast<uint32_t>(i + 1));
        uint8_t tmp = sbox[i];
        sbox[i] = sbox[j];
        sbox[j] = tmp;
    }
    return sbox;
}

// Алфавит Base64 (свой порядок символов усложняет стандартный декодер)
constexpr const char* kB64Alphabet =
    "QWERTYUIOPASDFGHJKLZXCVBNMqwertyuiopasdfghjklzxcvbnm0123456789+/";

int b64Val(unsigned char c) {
    for (int i = 0; i < 64; ++i) {
        if (static_cast<unsigned char>(kB64Alphabet[i]) == c) {
            return i;
        }
    }
    if (c == '=') return -2;
    return -1;
}

std::string b64Encode(const std::vector<uint8_t>& data) {
    std::string out;
    int val = 0;
    int valb = -6;
    for (uint8_t c : data) {
        val = (val << 8) + c;
        valb += 8;
        while (valb >= 0) {
            out.push_back(kB64Alphabet[(val >> valb) & 0x3F]);
            valb -= 6;
        }
    }
    if (valb > -6) {
        out.push_back(kB64Alphabet[((val << 8) >> (valb + 8)) & 0x3F]);
    }
    while (out.size() % 4) {
        out.push_back('=');
    }
    return out;
}

std::vector<uint8_t> b64Decode(const std::string& input) {
    std::vector<uint8_t> out;
    int val = 0;
    int valb = -8;
    for (unsigned char c : input) {
        if (c == ' ' || c == '\n' || c == '\r') continue;
        int d = b64Val(c);
        if (d == -1) return {};
        if (d == -2) break;
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
            out.push_back(static_cast<uint8_t>((val >> valb) & 0xFF));
            valb -= 8;
        }
    }
    return out;
}

// Формат полезных данных перед шифрованием: [len][bytes...][tag]
std::string decryptPassword(const std::string& blob) {
    std::vector<uint8_t> cipher = b64Decode(blob);
    if (cipher.size() < 2) {
        return "";
    }

    const auto sbox = buildSBox();
    std::array<uint8_t, 256> invSbox{};
    for (int i = 0; i < 256; ++i) {
        invSbox[sbox[i]] = static_cast<uint8_t>(i);
    }

    // Обратный проход 3 раундов
    constexpr int kRounds = 3;
    for (int r = kRounds - 1; r >= 0; --r) {
        uint32_t state = kSeed ^ (static_cast<uint32_t>(r + 1) * 0x85EBCA6Bu);
        uint8_t prev = static_cast<uint8_t>(r * 37 + 0x5A);

        for (size_t i = 0; i < cipher.size(); ++i) {
            uint8_t cur = cipher[i];
            uint8_t kByte = kMasterKey[(i + static_cast<size_t>(r) * 5) % kMasterKey.size()];
            state = rotl32(state ^ kByte ^ prev, 7) + 0x27D4EB2Fu;
            uint8_t streamByte = static_cast<uint8_t>((state >> ((i % 4) * 8)) & 0xFF) ^ sbox[(i + r) & 0xFF];

            uint8_t unmixed = static_cast<uint8_t>(cur ^ streamByte);
            cipher[i] = invSbox[unmixed];
            prev = cur;
        }
    }

    uint8_t plainLen = cipher[0];
    if (plainLen == 0 || static_cast<size_t>(plainLen) + 2 > cipher.size()) {
        return "";
    }

    uint8_t tag = 0xA7;
    for (size_t i = 0; i < plainLen; ++i) {
        tag = static_cast<uint8_t>(rotl32(tag ^ cipher[1 + i], 3) ^ kMasterKey[i % kMasterKey.size()]);
    }

    if (cipher[1 + plainLen] != tag) {
        return "";
    }

    return std::string(reinterpret_cast<const char*>(&cipher[1]), plainLen);
}

// Вспомогательная функция для генерации зашифрованной строки под свой пароль
std::string encryptSecret(const std::string& plain) {
    if (plain.empty() || plain.size() > 250) {
        return "";
    }
    const auto sbox = buildSBox();

    std::vector<uint8_t> buf;
    buf.reserve(plain.size() + 2);
    buf.push_back(static_cast<uint8_t>(plain.size()));
    for (char c : plain) {
        buf.push_back(static_cast<uint8_t>(c));
    }

    uint8_t tag = 0xA7;
    for (size_t i = 0; i < plain.size(); ++i) {
        tag = static_cast<uint8_t>(rotl32(tag ^ static_cast<uint8_t>(plain[i]), 3) ^ kMasterKey[i % kMasterKey.size()]);
    }
    buf.push_back(tag);

    constexpr int kRounds = 3;
    for (int r = 0; r < kRounds; ++r) {
        uint32_t state = kSeed ^ (static_cast<uint32_t>(r + 1) * 0x85EBCA6Bu);
        uint8_t prev = static_cast<uint8_t>(r * 37 + 0x5A);

        for (size_t i = 0; i < buf.size(); ++i) {
            uint8_t sub = sbox[buf[i]];
            uint8_t kByte = kMasterKey[(i + static_cast<size_t>(r) * 5) % kMasterKey.size()];
            state = rotl32(state ^ kByte ^ prev, 7) + 0x27D4EB2Fu;
            uint8_t streamByte = static_cast<uint8_t>((state >> ((i % 4) * 8)) & 0xFF) ^ sbox[(i + r) & 0xFF];

            uint8_t enc = static_cast<uint8_t>(sub ^ streamByte);
            buf[i] = enc;
            prev = enc;
        }
    }

    return b64Encode(buf);
}

} // namespace

extern "C"
JNIEXPORT jboolean JNICALL
Java_elite_locker_NativeBridge_verifyPassword(JNIEnv* env, jclass clazz,
                                              jstring enteredPassword,
                                              jstring encryptedOverride) {
    if (enteredPassword == nullptr) {
        return JNI_FALSE;
    }

    const char* enteredChars = env->GetStringUTFChars(enteredPassword, nullptr);
    if (enteredChars == nullptr) {
        return JNI_FALSE;
    }
    std::string entered(enteredChars);
    env->ReleaseStringUTFChars(enteredPassword, enteredChars);

    std::string blob = kEncryptedBlob;
    if (encryptedOverride != nullptr) {
        const char* encChars = env->GetStringUTFChars(encryptedOverride, nullptr);
        if (encChars != nullptr) {
            std::string ov(encChars);
            env->ReleaseStringUTFChars(encryptedOverride, encChars);
            if (!ov.empty()) {
                blob = ov;
            }
        }
    }

    std::string realPass = decryptPassword(blob);
    if (realPass.empty()) {
        return JNI_FALSE;
    }
    return (entered == realPass) ? JNI_TRUE : JNI_FALSE;
}
