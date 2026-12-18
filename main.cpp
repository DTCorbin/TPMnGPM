#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <bcrypt.h>
#include <conio.h>

#include <algorithm>
#include <cctype>
#include <cstdint>
#include <fstream>
#include <iostream>
#include <iterator>
#include <optional>
#include <sstream>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

namespace {

constexpr ULONG kPbkdf2Iterations = 300000;
constexpr std::size_t kSaltSize = 16;
constexpr std::size_t kNonceSize = 12;
constexpr std::size_t kTagSize = 16;
constexpr std::size_t kKeySize = 32;
constexpr char kVaultFile[] = "vault.dat";
constexpr char kThemeFile[] = "theme.cfg";

struct ColorScheme {
    const char* name;
    int accent;
    int border;
    int muted;
    int selectedForeground;
    int selectedBackground;
    int actionForeground;
    int actionBackground;
    int status;
};

constexpr ColorScheme kColorSchemes[] = {
    {"Classic", 45, 39, 244, 16, 51, 16, 45, 82},
    {"Ocean", 39, 33, 244, 16, 117, 16, 39, 82},
    {"Forest", 82, 28, 244, 16, 120, 16, 82, 120},
    {"Amber", 214, 172, 244, 16, 229, 16, 214, 220},
    {"Monochrome", 255, 250, 245, 16, 250, 16, 252, 250},
};

enum class Style { Normal, Title, Border, Muted, Selected, Action, Status, Error };

std::size_t findScheme(const std::string& name) {
    for (std::size_t i = 0; i < std::size(kColorSchemes); ++i) {
        if (name == kColorSchemes[i].name) return i;
    }
    throw std::runtime_error("Unknown color scheme in theme.cfg: " + name);
}

std::size_t loadScheme() {
    const DWORD attributes = GetFileAttributesA(kThemeFile);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return 0;
        throw std::runtime_error("Could not inspect theme.cfg");
    }
    std::ifstream input(kThemeFile);
    std::string name;
    if (!input || !std::getline(input, name)) {
        throw std::runtime_error("Could not read color scheme from theme.cfg");
    }
    return findScheme(name);
}

void saveScheme(std::size_t index) {
    if (index >= std::size(kColorSchemes)) {
        throw std::runtime_error("Invalid color scheme selection");
    }
    std::ofstream output(kThemeFile, std::ios::trunc);
    if (!output) throw std::runtime_error("Could not open theme.cfg for writing");
    output << kColorSchemes[index].name << '\n';
    output.flush();
    if (!output) throw std::runtime_error("Could not write theme.cfg");
}

[[noreturn]] void throwStatus(const char* operation, NTSTATUS status) {
    std::ostringstream message;
    message << operation << " failed (Windows status 0x" << std::hex
            << static_cast<unsigned long>(status) << ")";
    throw std::runtime_error(message.str());
}

void checkStatus(const char* operation, NTSTATUS status) {
    if (status < 0) {
        throwStatus(operation, status);
    }
}

struct AlgorithmHandle {
    BCRYPT_ALG_HANDLE value = nullptr;
    ~AlgorithmHandle() {
        if (value) BCryptCloseAlgorithmProvider(value, 0);
    }
};

struct KeyHandle {
    BCRYPT_KEY_HANDLE value = nullptr;
    ~KeyHandle() {
        if (value) BCryptDestroyKey(value);
    }
};

void randomBytes(std::vector<unsigned char>& output) {
    if (output.size() > static_cast<std::size_t>(ULONG_MAX)) {
        throw std::runtime_error("Random request is too large");
    }
    checkStatus("Secure random generator",
                BCryptGenRandom(nullptr, output.data(),
                                static_cast<ULONG>(output.size()),
                                BCRYPT_USE_SYSTEM_PREFERRED_RNG));
}

std::vector<unsigned char> randomBytes(std::size_t count) {
    std::vector<unsigned char> result(count);
    randomBytes(result);
    return result;
}

void erase(std::string& value) {
    if (!value.empty()) {
        SecureZeroMemory(value.data(), value.size());
        value.clear();
    }
}

void erase(std::vector<unsigned char>& value) {
    if (!value.empty()) {
        SecureZeroMemory(value.data(), value.size());
        value.clear();
    }
}

struct VectorWiper {
    std::vector<unsigned char>& value;
    ~VectorWiper() { erase(value); }
};

struct StringWiper {
    std::string& value;
    ~StringWiper() { erase(value); }
};

std::string toHex(const std::vector<unsigned char>& bytes) {
    static constexpr char digits[] = "0123456789abcdef";
    std::string result;
    result.reserve(bytes.size() * 2);
    for (unsigned char byte : bytes) {
        result.push_back(digits[byte >> 4]);
        result.push_back(digits[byte & 0x0f]);
    }
    return result;
}

std::vector<unsigned char> fromHex(const std::string& text) {
    if (text.size() % 2 != 0) {
        throw std::runtime_error("Invalid hexadecimal data in vault");
    }
    auto nibble = [](char c) -> unsigned char {
        if (c >= '0' && c <= '9') return static_cast<unsigned char>(c - '0');
        if (c >= 'a' && c <= 'f') return static_cast<unsigned char>(c - 'a' + 10);
        if (c >= 'A' && c <= 'F') return static_cast<unsigned char>(c - 'A' + 10);
        throw std::runtime_error("Invalid hexadecimal data in vault");
    };
    std::vector<unsigned char> result;
    result.reserve(text.size() / 2);
    for (std::size_t i = 0; i < text.size(); i += 2) {
        result.push_back(static_cast<unsigned char>((nibble(text[i]) << 4) |
                                                    nibble(text[i + 1])));
    }
    return result;
}

std::string base64Encode(const std::string& input) {
    static constexpr char alphabet[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    std::string output;
    unsigned int buffer = 0;
    int bits = 0;
    for (unsigned char c : input) {
        buffer = (buffer << 8) | c;
        bits += 8;
        while (bits >= 6) {
            bits -= 6;
            output.push_back(alphabet[(buffer >> bits) & 0x3f]);
        }
    }
    if (bits > 0) output.push_back(alphabet[(buffer << (6 - bits)) & 0x3f]);
    return output;
}

std::string base64Decode(const std::string& input) {
    auto value = [](char c) -> int {
        if (c >= 'A' && c <= 'Z') return c - 'A';
        if (c >= 'a' && c <= 'z') return c - 'a' + 26;
        if (c >= '0' && c <= '9') return c - '0' + 52;
        if (c == '-') return 62;
        if (c == '_') return 63;
        return -1;
    };
    std::string output;
    unsigned int buffer = 0;
    int bits = 0;
    for (char c : input) {
        const int decoded = value(c);
        if (decoded < 0) throw std::runtime_error("Invalid site name in vault");
        buffer = (buffer << 6) | static_cast<unsigned int>(decoded);
        bits += 6;
        if (bits >= 8) {
            bits -= 8;
            output.push_back(static_cast<char>((buffer >> bits) & 0xff));
        }
    }
    if (bits == 6) throw std::runtime_error("Invalid site name in vault");
    return output;
}

void appendLength(std::vector<unsigned char>& output, std::size_t length) {
    if (length > UINT32_MAX) throw std::runtime_error("Credential is too large");
    const auto n = static_cast<std::uint32_t>(length);
    for (int i = 0; i < 4; ++i) {
        output.push_back(static_cast<unsigned char>((n >> (i * 8)) & 0xff));
    }
}

std::uint32_t readLength(const std::vector<unsigned char>& input, std::size_t& offset) {
    if (offset + 4 > input.size()) throw std::runtime_error("Invalid encrypted record");
    std::uint32_t result = 0;
    for (int i = 0; i < 4; ++i) {
        result |= static_cast<std::uint32_t>(input[offset++]) << (i * 8);
    }
    return result;
}

std::vector<unsigned char> deriveKey(const std::string& master,
                                     const std::vector<unsigned char>& salt) {
    if (master.empty()) throw std::runtime_error("Master password cannot be empty");
    AlgorithmHandle algorithm;
    checkStatus("Open SHA-256",
                BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_SHA256_ALGORITHM,
                                            nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG));
    std::vector<unsigned char> key(kKeySize);
    const NTSTATUS status = BCryptDeriveKeyPBKDF2(
        algorithm.value,
        reinterpret_cast<PUCHAR>(const_cast<char*>(master.data())),
        static_cast<ULONG>(master.size()),
        const_cast<PUCHAR>(salt.data()), static_cast<ULONG>(salt.size()),
        kPbkdf2Iterations, key.data(), static_cast<ULONG>(key.size()), 0);
    if (status < 0) {
        erase(key);
        throwStatus("Derive encryption key", status);
    }
    return key;
}

struct Ciphertext {
    std::vector<unsigned char> bytes;
    std::vector<unsigned char> tag;
};

Ciphertext encryptGcm(const std::vector<unsigned char>& plaintext,
                      const std::vector<unsigned char>& key,
                      const std::vector<unsigned char>& nonce,
                      const std::string& site) {
    AlgorithmHandle algorithm;
    checkStatus("Open AES",
                BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_AES_ALGORITHM,
                                            nullptr, 0));
    checkStatus("Enable AES-GCM",
                BCryptSetProperty(algorithm.value, BCRYPT_CHAINING_MODE,
                                 reinterpret_cast<PUCHAR>(
                                     const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                 sizeof(BCRYPT_CHAIN_MODE_GCM), 0));
    DWORD objectLength = 0;
    DWORD resultLength = 0;
    checkStatus("Read AES key size",
                BCryptGetProperty(algorithm.value, BCRYPT_OBJECT_LENGTH,
                                  reinterpret_cast<PUCHAR>(&objectLength),
                                  sizeof(objectLength), &resultLength, 0));
    std::vector<unsigned char> keyObject(objectLength);
    VectorWiper wipeKeyObject{keyObject};
    KeyHandle aesKey;
    checkStatus("Create AES key",
                BCryptGenerateSymmetricKey(algorithm.value, &aesKey.value,
                                           keyObject.data(), objectLength,
                                           const_cast<PUCHAR>(key.data()),
                                           static_cast<ULONG>(key.size()), 0));

    Ciphertext encrypted;
    encrypted.bytes.resize(plaintext.size());
    encrypted.tag.resize(kTagSize);
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = const_cast<PUCHAR>(nonce.data());
    auth.cbNonce = static_cast<ULONG>(nonce.size());
    auth.pbAuthData = reinterpret_cast<PUCHAR>(const_cast<char*>(site.data()));
    auth.cbAuthData = static_cast<ULONG>(site.size());
    auth.pbTag = encrypted.tag.data();
    auth.cbTag = static_cast<ULONG>(encrypted.tag.size());
    ULONG written = 0;
    checkStatus("Encrypt credentials",
                BCryptEncrypt(aesKey.value,
                              const_cast<PUCHAR>(plaintext.data()),
                              static_cast<ULONG>(plaintext.size()), &auth,
                              nullptr, 0, encrypted.bytes.data(),
                              static_cast<ULONG>(encrypted.bytes.size()), &written, 0));
    encrypted.bytes.resize(written);
    return encrypted;
}

std::vector<unsigned char> decryptGcm(const std::vector<unsigned char>& ciphertext,
                                      const std::vector<unsigned char>& tag,
                                      const std::vector<unsigned char>& key,
                                      const std::vector<unsigned char>& nonce,
                                      const std::string& site) {
    AlgorithmHandle algorithm;
    checkStatus("Open AES",
                BCryptOpenAlgorithmProvider(&algorithm.value, BCRYPT_AES_ALGORITHM,
                                            nullptr, 0));
    checkStatus("Enable AES-GCM",
                BCryptSetProperty(algorithm.value, BCRYPT_CHAINING_MODE,
                                 reinterpret_cast<PUCHAR>(
                                     const_cast<wchar_t*>(BCRYPT_CHAIN_MODE_GCM)),
                                 sizeof(BCRYPT_CHAIN_MODE_GCM), 0));
    DWORD objectLength = 0;
    DWORD resultLength = 0;
    checkStatus("Read AES key size",
                BCryptGetProperty(algorithm.value, BCRYPT_OBJECT_LENGTH,
                                  reinterpret_cast<PUCHAR>(&objectLength),
                                  sizeof(objectLength), &resultLength, 0));
    std::vector<unsigned char> keyObject(objectLength);
    VectorWiper wipeKeyObject{keyObject};
    KeyHandle aesKey;
    checkStatus("Create AES key",
                BCryptGenerateSymmetricKey(algorithm.value, &aesKey.value,
                                           keyObject.data(), objectLength,
                                           const_cast<PUCHAR>(key.data()),
                                           static_cast<ULONG>(key.size()), 0));

    std::vector<unsigned char> plaintext(ciphertext.size());
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO auth;
    BCRYPT_INIT_AUTH_MODE_INFO(auth);
    auth.pbNonce = const_cast<PUCHAR>(nonce.data());
    auth.cbNonce = static_cast<ULONG>(nonce.size());
    auth.pbAuthData = reinterpret_cast<PUCHAR>(const_cast<char*>(site.data()));
    auth.cbAuthData = static_cast<ULONG>(site.size());
    auth.pbTag = const_cast<PUCHAR>(tag.data());
    auth.cbTag = static_cast<ULONG>(tag.size());
    ULONG written = 0;
    const NTSTATUS status =
        BCryptDecrypt(aesKey.value, const_cast<PUCHAR>(ciphertext.data()),
                      static_cast<ULONG>(ciphertext.size()), &auth, nullptr, 0,
                      plaintext.data(), static_cast<ULONG>(plaintext.size()),
                      &written, 0);
    if (status < 0) {
        erase(plaintext);
        throwStatus("Decrypt credentials (wrong master password or damaged vault)", status);
    }
    plaintext.resize(written);
    return plaintext;
}

struct Entry {
    std::string site;
    std::string salt;
    std::string nonce;
    std::string tag;
    std::string ciphertext;
};

Entry encryptEntry(const std::string& site, const std::string& username,
                   const std::string& password, const std::string& master) {
    std::vector<unsigned char> salt = randomBytes(kSaltSize);
    std::vector<unsigned char> nonce = randomBytes(kNonceSize);
    std::vector<unsigned char> plaintext;
    VectorWiper wipePlaintext{plaintext};
    appendLength(plaintext, username.size());
    plaintext.insert(plaintext.end(), username.begin(), username.end());
    appendLength(plaintext, password.size());
    plaintext.insert(plaintext.end(), password.begin(), password.end());
    std::vector<unsigned char> key = deriveKey(master, salt);
    VectorWiper wipeKey{key};
    Ciphertext encrypted = encryptGcm(plaintext, key, nonce, site);
    return {site, toHex(salt), toHex(nonce), toHex(encrypted.tag),
            toHex(encrypted.bytes)};
}

std::pair<std::string, std::string> decryptEntry(const Entry& entry,
                                                 const std::string& master) {
    auto salt = fromHex(entry.salt);
    auto nonce = fromHex(entry.nonce);
    auto tag = fromHex(entry.tag);
    auto ciphertext = fromHex(entry.ciphertext);
    if (salt.size() != kSaltSize || nonce.size() != kNonceSize ||
        tag.size() != kTagSize) {
        throw std::runtime_error("Invalid encrypted record sizes");
    }
    std::vector<unsigned char> key = deriveKey(master, salt);
    VectorWiper wipeKey{key};
    std::vector<unsigned char> plaintext = decryptGcm(ciphertext, tag, key, nonce,
                                                       entry.site);
    VectorWiper wipePlaintext{plaintext};
    std::size_t offset = 0;
    const std::uint32_t usernameLength = readLength(plaintext, offset);
    if (usernameLength > plaintext.size() - offset) {
        throw std::runtime_error("Invalid encrypted record");
    }
    std::string username(plaintext.begin() + offset,
                         plaintext.begin() + offset + usernameLength);
    StringWiper wipeUsername{username};
    offset += usernameLength;
    const std::uint32_t passwordLength = readLength(plaintext, offset);
    if (passwordLength != plaintext.size() - offset) {
        throw std::runtime_error("Invalid encrypted record");
    }
    std::string password(plaintext.begin() + offset, plaintext.end());
    return {std::move(username), std::move(password)};
}

std::vector<std::string> split(const std::string& row, char delimiter) {
    std::vector<std::string> fields;
    std::size_t start = 0;
    for (;;) {
        const std::size_t end = row.find(delimiter, start);
        fields.push_back(row.substr(start, end == std::string::npos
                                              ? end
                                              : end - start));
        if (end == std::string::npos) break;
        start = end + 1;
    }
    return fields;
}

std::vector<Entry> loadVault() {
    const DWORD attributes = GetFileAttributesA(kVaultFile);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return {};
        throw std::runtime_error("Could not inspect vault.dat");
    }
    std::ifstream input(kVaultFile, std::ios::binary);
    if (!input) throw std::runtime_error("Could not read vault.dat");
    std::vector<Entry> entries;
    std::string row;
    std::size_t line = 0;
    while (std::getline(input, row)) {
        ++line;
        if (row.empty()) continue;
        auto fields = split(row, ':');
        if (fields.size() != 6 || fields[0] != "v1") {
            throw std::runtime_error("Invalid vault record on line " +
                                     std::to_string(line));
        }
        try {
            entries.push_back({base64Decode(fields[1]), fields[2], fields[3],
                               fields[4], fields[5]});
        } catch (const std::exception& error) {
            throw std::runtime_error("Invalid vault record on line " +
                                     std::to_string(line) + ": " + error.what());
        }
    }
    if (input.bad()) throw std::runtime_error("Error while reading vault.dat");
    return entries;
}

void saveVault(const std::vector<Entry>& entries) {
    std::string contents;
    for (const Entry& entry : entries) {
        contents += "v1:" + base64Encode(entry.site) + ':' + entry.salt + ':' +
                    entry.nonce + ':' + entry.tag + ':' + entry.ciphertext + '\n';
    }

    std::string temporaryPath;
    HANDLE file = INVALID_HANDLE_VALUE;
    for (int attempt = 0; attempt < 8; ++attempt) {
        temporaryPath = std::string(kVaultFile) + ".tmp." + toHex(randomBytes(8));
        file = CreateFileA(temporaryPath.c_str(), GENERIC_WRITE, 0, nullptr,
                           CREATE_NEW, FILE_ATTRIBUTE_TEMPORARY, nullptr);
        if (file != INVALID_HANDLE_VALUE) break;
        if (GetLastError() != ERROR_FILE_EXISTS) {
            throw std::runtime_error("Could not create temporary vault file");
        }
    }
    if (file == INVALID_HANDLE_VALUE) {
        throw std::runtime_error("Could not create a unique temporary vault file");
    }

    try {
        std::size_t offset = 0;
        while (offset < contents.size()) {
            const DWORD chunk = static_cast<DWORD>(
                std::min<std::size_t>(contents.size() - offset, MAXDWORD));
            DWORD written = 0;
            if (!WriteFile(file, contents.data() + offset, chunk, &written, nullptr) ||
                written == 0) {
                throw std::runtime_error("Could not write temporary vault file");
            }
            offset += written;
        }
        if (!FlushFileBuffers(file)) {
            throw std::runtime_error("Could not flush temporary vault file");
        }
        if (!CloseHandle(file)) {
            file = INVALID_HANDLE_VALUE;
            throw std::runtime_error("Could not close temporary vault file");
        }
        file = INVALID_HANDLE_VALUE;
        if (!MoveFileExA(temporaryPath.c_str(), kVaultFile,
                         MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)) {
            throw std::runtime_error("Could not replace vault.dat");
        }
    } catch (...) {
        if (file != INVALID_HANDLE_VALUE) CloseHandle(file);
        DeleteFileA(temporaryPath.c_str());
        throw;
    }
}

enum class Key {
    Other, Up, Down, Left, Right, Tab, Enter, Space, Escape, Backspace, Character
};

struct KeyPress {
    Key key = Key::Other;
    char character = 0;
};

KeyPress readKey() {
    int c = _getch();
    if (c == 0 || c == 224) {
        c = _getch();
        switch (c) {
            case 72: return {Key::Up, 0};
            case 80: return {Key::Down, 0};
            case 75: return {Key::Left, 0};
            case 77: return {Key::Right, 0};
            default: return {};
        }
    }
    if (c == 9) return {Key::Tab, 0};
    if (c == 13) return {Key::Enter, 0};
    if (c == 27) return {Key::Escape, 0};
    if (c == 8) return {Key::Backspace, 0};
    if (c == ' ') return {Key::Space, 0};
    if (c >= 32 && c <= 126) return {Key::Character, static_cast<char>(c)};
    return {};
}

class Terminal {
public:
    explicit Terminal(std::size_t scheme) : output_(GetStdHandle(STD_OUTPUT_HANDLE)),
                                             scheme_(scheme) {
        if (output_ == INVALID_HANDLE_VALUE || output_ == nullptr) {
            throw std::runtime_error("No usable Windows console was found");
        }
        if (!GetConsoleMode(output_, &originalMode_)) {
            throw std::runtime_error("This application requires a Windows terminal");
        }
        if (!SetConsoleMode(output_, originalMode_ | ENABLE_VIRTUAL_TERMINAL_PROCESSING)) {
            throw std::runtime_error("Could not enable terminal display mode");
        }
        std::cout << "\x1b[?1049h\x1b[?25l";
        std::cout.flush();
    }

    ~Terminal() {
        std::cout << "\x1b[0m\x1b[?25h\x1b[?1049l";
        std::cout.flush();
        SetConsoleMode(output_, originalMode_);
    }

    std::pair<int, int> size() const {
        CONSOLE_SCREEN_BUFFER_INFO info{};
        if (!GetConsoleScreenBufferInfo(output_, &info)) return {80, 25};
        return {info.srWindow.Right - info.srWindow.Left + 1,
                info.srWindow.Bottom - info.srWindow.Top + 1};
    }

    void clear() const {
        std::cout << "\x1b[2J\x1b[H";
    }

    void put(int x, int y, const std::string& text,
             Style style = Style::Normal) const {
        const auto dimensions = size();
        if (x < 0 || y < 0 || y >= dimensions.second || x >= dimensions.first) return;
        std::cout << "\x1b[" << (y + 1) << ';' << (x + 1) << 'H';
        const std::size_t length =
            std::min(text.size(), static_cast<std::size_t>(dimensions.first - x));
        std::cout << color(style);
        std::cout.write(text.data(), static_cast<std::streamsize>(length));
        std::cout << "\x1b[0m";
    }

    void setScheme(std::size_t scheme) { scheme_ = scheme; }
    std::size_t scheme() const { return scheme_; }
    void frame() const { std::cout.flush(); }

private:
    std::string color(Style style) const {
        const ColorScheme& scheme = kColorSchemes[scheme_];
        switch (style) {
            case Style::Title:
                return "\x1b[1;38;5;" + std::to_string(scheme.accent) + "m";
            case Style::Border:
                return "\x1b[38;5;" + std::to_string(scheme.border) + "m";
            case Style::Muted:
                return "\x1b[38;5;" + std::to_string(scheme.muted) + "m";
            case Style::Selected:
                return "\x1b[1;38;5;" + std::to_string(scheme.selectedForeground) +
                       ";48;5;" + std::to_string(scheme.selectedBackground) + "m";
            case Style::Action:
                return "\x1b[1;38;5;" + std::to_string(scheme.actionForeground) +
                       ";48;5;" + std::to_string(scheme.actionBackground) + "m";
            case Style::Status:
                return "\x1b[38;5;" + std::to_string(scheme.status) + "m";
            case Style::Error:
                return "\x1b[1;38;5;196m";
            case Style::Normal:
                return "\x1b[39m";
        }
        return "\x1b[39m";
    }

    HANDLE output_;
    DWORD originalMode_ = 0;
    std::size_t scheme_;
};

std::string masked(const std::string& value) {
    return std::string(value.size(), '*');
}

std::string strength(const std::string& password) {
    bool lower = false, upper = false, digit = false, special = false;
    for (unsigned char c : password) {
        lower = lower || std::islower(c);
        upper = upper || std::isupper(c);
        digit = digit || std::isdigit(c);
        special = special || !std::isalnum(c);
    }
    const int score = (password.size() >= 12) + lower + upper + digit + special;
    auto mark = [](bool passed) { return passed ? "OK" : "--"; };
    return "Strength " + std::to_string(score) + "/5  len:" +
           mark(password.size() >= 12) + " lower:" + mark(lower) +
           " upper:" + mark(upper) + " num:" + mark(digit) +
           " symbol:" + mark(special);
}

std::uint32_t random32() {
    auto bytes = randomBytes(4);
    return static_cast<std::uint32_t>(bytes[0]) |
           (static_cast<std::uint32_t>(bytes[1]) << 8) |
           (static_cast<std::uint32_t>(bytes[2]) << 16) |
           (static_cast<std::uint32_t>(bytes[3]) << 24);
}

std::size_t randomBelow(std::size_t limit) {
    if (limit == 0 || limit > UINT32_MAX) throw std::runtime_error("Invalid random range");
    const std::uint32_t bound = static_cast<std::uint32_t>(limit);
    const std::uint32_t threshold = static_cast<std::uint32_t>(-bound) % bound;
    for (;;) {
        const std::uint32_t value = random32();
        if (value >= threshold) return value % bound;
    }
}

std::string generatePassword(std::size_t length) {
    static const std::string lower = "abcdefghijklmnopqrstuvwxyz";
    static const std::string upper = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
    static const std::string digits = "0123456789";
    static const std::string symbols = "!@#$%^&*()-_=+[]{};,.?";
    static const std::string all = lower + upper + digits + symbols;
    std::string result;
    result.reserve(length);
    result.push_back(lower[randomBelow(lower.size())]);
    result.push_back(upper[randomBelow(upper.size())]);
    result.push_back(digits[randomBelow(digits.size())]);
    result.push_back(symbols[randomBelow(symbols.size())]);
    while (result.size() < length) result.push_back(all[randomBelow(all.size())]);
    for (std::size_t i = result.size(); i > 1; --i) {
        std::swap(result[i - 1], result[randomBelow(i)]);
    }
    return result;
}

void drawCenteredBox(const Terminal& terminal, const std::string& title,
                     const std::vector<std::string>& lines) {
    const auto [width, height] = terminal.size();
    const int boxWidth = std::min(std::max(44, width - 8), 72);
    const int boxHeight = static_cast<int>(lines.size()) + 4;
    const int left = std::max(0, (width - boxWidth) / 2);
    const int top = std::max(0, (height - boxHeight) / 2);
    const std::string horizontal(static_cast<std::size_t>(std::max(0, boxWidth - 2)), '-');
    terminal.put(left, top, "+" + horizontal + "+", Style::Border);
    terminal.put(left, top + 1, "| " + title, Style::Title);
    for (int y = top + 2; y < top + boxHeight - 1; ++y) {
        terminal.put(left, y, "|" + std::string(static_cast<std::size_t>(
                                      std::max(0, boxWidth - 2)), ' ') + "|",
                    Style::Border);
    }
    for (std::size_t i = 0; i < lines.size(); ++i) {
        terminal.put(left + 2, top + 2 + static_cast<int>(i), lines[i],
                     i == 0 ? Style::Normal : Style::Muted);
    }
    terminal.put(left, top + boxHeight - 1, "+" + horizontal + "+", Style::Border);
}

struct AddForm {
    std::string site;
    std::string username;
    std::string password;
    std::string master;
    std::string length = "20";
    bool generate = false;
    bool editing = false;
    int focus = 0;
    std::string message;
    ~AddForm() {
        erase(username);
        erase(password);
        erase(master);
    }
};

void drawForm(const Terminal& terminal, const AddForm& form) {
    const auto [width, height] = terminal.size();
    const int boxWidth = std::min(std::max(56, width - 4), 76);
    const int boxHeight = 17;
    const int left = std::max(0, (width - boxWidth) / 2);
    const int top = std::max(0, (height - boxHeight) / 2);
    terminal.clear();
    terminal.put(left, top, "+" + std::string(boxWidth - 2, '-') + "+", Style::Border);
    terminal.put(left + 2, top + 1,
                 form.editing ? "Edit password entry" : "Add password entry",
                 Style::Title);
    const std::vector<std::string> labels = {
        "Website: ", "Username: ", "Password: ", "Generate password: ",
        "Password length: ", "Master password: "
    };
    const std::vector<std::string> values = {
        form.site, form.username, masked(form.password),
        form.generate ? "[x]" : "[ ]", form.length, masked(form.master)
    };
    for (int i = 0; i < 6; ++i) {
        const int y = top + 3 + i;
        terminal.put(left + 2, y, form.focus == i ? ">" : " ",
                     form.focus == i ? Style::Title : Style::Normal);
        terminal.put(left + 4, y, labels[i] + values[i],
                     form.focus == i ? Style::Selected : Style::Normal);
    }
    terminal.put(left + 4, top + 9, strength(form.password), Style::Status);
    terminal.put(left + 4, top + 10, form.message,
                 form.message.empty() ? Style::Muted : Style::Error);
    const std::string saveLabel = form.editing ? "> [ Save changes ]" : "> [ Submit ]";
    terminal.put(left + 4, top + 12,
                 form.focus == 6
                     ? saveLabel
                     : form.editing ? "  [ Save changes ]" : "  [ Submit ]",
                 form.focus == 6 ? Style::Action : Style::Normal);
    terminal.put(left + 22, top + 12, form.focus == 7 ? "> [ Cancel ]" : "  [ Cancel ]",
                 form.focus == 7 ? Style::Action : Style::Normal);
    terminal.put(left + 2, top + 14, "Tab / arrows / hjkl / wsad to navigate; Space or Enter selects.",
                 Style::Muted);
    terminal.put(left, top + boxHeight - 1, "+" + std::string(boxWidth - 2, '-') + "+",
                 Style::Border);
    terminal.frame();
}

void appendInput(std::string& value, const KeyPress& key, std::size_t maxLength = 256) {
    if (key.key == Key::Backspace) {
        if (!value.empty()) value.pop_back();
    } else if (key.key == Key::Space && value.size() < maxLength) {
        value.push_back(' ');
    } else if (key.key == Key::Character && value.size() < maxLength) {
        value.push_back(key.character);
    }
}

bool editOrAddEntry(Terminal& terminal, std::vector<Entry>& entries,
                    std::optional<std::size_t> editIndex = std::nullopt,
                    const std::string& site = {},
                    const std::string& username = {},
                    const std::string& password = {},
                    const std::string& master = {}) {
    AddForm form;
    form.editing = editIndex.has_value();
    form.site = site;
    form.username = username;
    form.password = password;
    form.master = master;
    for (;;) {
        drawForm(terminal, form);
        const KeyPress key = readKey();
        if (key.key == Key::Escape) return false;
        if ((form.focus == 0 || form.focus == 1 || form.focus == 2 ||
             form.focus == 4 || form.focus == 5) &&
            (key.key == Key::Character || key.key == Key::Space ||
             key.key == Key::Backspace)) {
            if (form.focus == 0) appendInput(form.site, key);
            else if (form.focus == 1) appendInput(form.username, key);
            else if (form.focus == 2) appendInput(form.password, key, 1024);
            else if (form.focus == 4) {
                if (key.key != Key::Character ||
                    (key.character >= '0' && key.character <= '9')) {
                    appendInput(form.length, key, 3);
                    if (form.generate) {
                        try {
                            const std::size_t length = std::stoul(form.length);
                            if (length >= 4 && length <= 128) {
                                erase(form.password);
                                form.password = generatePassword(length);
                            }
                        } catch (const std::exception&) {
                            form.message = "Password length must be 4-128.";
                        }
                    }
                }
            }
            else appendInput(form.master, key, 1024);
            continue;
        }
        if (key.key == Key::Tab || key.key == Key::Down ||
            (key.key == Key::Character &&
             (key.character == 's' || key.character == 'j'))) {
            form.focus = (form.focus + 1) % 8;
            continue;
        }
        if (key.key == Key::Up ||
            (key.key == Key::Character &&
             (key.character == 'w' || key.character == 'k'))) {
            form.focus = (form.focus + 7) % 8;
            continue;
        }
        if (key.key == Key::Left ||
            (key.key == Key::Character &&
             (key.character == 'h' || key.character == 'a'))) {
            form.focus = (form.focus + 7) % 8;
            continue;
        }
        if (key.key == Key::Right ||
            (key.key == Key::Character &&
             (key.character == 'l' || key.character == 'd'))) {
            form.focus = (form.focus + 1) % 8;
            continue;
        }

        if ((key.key == Key::Space || key.key == Key::Enter) && form.focus == 3) {
            form.generate = !form.generate;
            if (form.generate) {
                try {
                    std::size_t length = std::stoul(form.length);
                    if (length < 4 || length > 128) {
                        throw std::runtime_error("Password length must be 4-128");
                    }
                    erase(form.password);
                    form.password = generatePassword(length);
                    form.message.clear();
                } catch (const std::exception& error) {
                    form.generate = false;
                    form.message = error.what();
                }
            }
        } else if ((key.key == Key::Space || key.key == Key::Enter) &&
                   (form.focus == 6 || form.focus == 7)) {
            if (form.focus == 7) return false;
            if (form.site.empty() || form.username.empty() ||
                form.password.empty() || form.master.empty()) {
                form.message = "Website, username, password, and master password are required.";
                continue;
            }
            try {
                Entry entry = encryptEntry(form.site, form.username, form.password,
                                           form.master);
                std::vector<Entry> updated = entries;
                if (editIndex) updated[*editIndex] = std::move(entry);
                else updated.push_back(std::move(entry));
                saveVault(updated);
                entries.swap(updated);
                erase(form.password);
                erase(form.master);
                erase(form.username);
                return true;
            } catch (const std::exception& error) {
                form.message = error.what();
            }
        }
    }
}

bool unlockEntry(Terminal& terminal, const Entry& entry,
                 std::string& masterOutput, std::string& usernameOutput,
                 std::string& passwordOutput, const std::string& action) {
    std::string master;
    StringWiper wipeMaster{master};
    std::string message = "Enter the master password to " + action + " this entry.";
    for (;;) {
        terminal.clear();
        drawCenteredBox(terminal, entry.site,
                        {"Master password: " + masked(master), message,
                         "Enter: continue    Esc: cancel"});
        terminal.frame();
        const KeyPress key = readKey();
        if (key.key == Key::Escape) return false;
        if (key.key == Key::Backspace) {
            if (!master.empty()) master.pop_back();
        } else if (key.key == Key::Space && master.size() < 1024) {
            master.push_back(' ');
        } else if (key.key == Key::Character && master.size() < 1024) {
            master.push_back(key.character);
        } else if (key.key == Key::Enter) {
            try {
                auto credentials = decryptEntry(entry, master);
                masterOutput = std::move(master);
                usernameOutput = std::move(credentials.first);
                passwordOutput = std::move(credentials.second);
                return true;
            } catch (const std::exception& error) {
                message = error.what();
                erase(master);
            }
        }
    }
}

void revealCredentials(Terminal& terminal, const Entry& entry) {
    std::string master, username, password;
    StringWiper wipeMaster{master};
    StringWiper wipeUsername{username};
    StringWiper wipePassword{password};
    if (!unlockEntry(terminal, entry, master, username, password, "view")) return;
    terminal.clear();
    drawCenteredBox(terminal, entry.site,
                    {"Username: " + username, "Password: " + password,
                     "Press any key to close this window."});
    terminal.frame();
    readKey();
}

bool confirmDelete(Terminal& terminal, const std::string& site) {
    for (;;) {
        terminal.clear();
        drawCenteredBox(terminal, "Delete entry?",
                        {site, "This permanently removes the entry from vault.dat.",
                         "Press y to delete or any other key to cancel."});
        terminal.frame();
        const KeyPress key = readKey();
        if (key.key == Key::Character &&
            (key.character == 'y' || key.character == 'Y')) return true;
        if (key.key == Key::Escape ||
            (key.key == Key::Character &&
             (key.character == 'n' || key.character == 'N'))) return false;
        if (key.key != Key::Other) return false;
    }
}

void editSelected(Terminal& terminal, std::vector<Entry>& entries,
                  std::size_t index, std::string& status) {
    std::string master, username, password;
    StringWiper wipeMaster{master};
    StringWiper wipeUsername{username};
    StringWiper wipePassword{password};
    if (!unlockEntry(terminal, entries[index], master, username, password, "edit")) return;
    if (editOrAddEntry(terminal, entries, index, entries[index].site,
                       username, password, master)) {
        status = "Entry updated in vault.dat.";
    }
}

void deleteSelected(Terminal& terminal, std::vector<Entry>& entries,
                    std::size_t index, std::string& status) {
    std::string master, username, password;
    StringWiper wipeMaster{master};
    StringWiper wipeUsername{username};
    StringWiper wipePassword{password};
    if (!unlockEntry(terminal, entries[index], master, username, password, "delete")) return;
    if (!confirmDelete(terminal, entries[index].site)) return;
    std::vector<Entry> updated = entries;
    updated.erase(updated.begin() + static_cast<std::ptrdiff_t>(index));
    try {
        saveVault(updated);
        entries.swap(updated);
        status = "Entry deleted from vault.dat.";
    } catch (const std::exception& error) {
        status = error.what();
    }
}

void drawMain(const Terminal& terminal, const std::vector<Entry>& entries,
              std::size_t selected, int focus, const std::string& status) {
    const auto [width, height] = terminal.size();
    terminal.clear();
    if (width < 44 || height < 16) {
        terminal.put(0, 0, "Resize the terminal to at least 44 columns by 16 rows.");
        terminal.frame();
        return;
    }
    const int listWidth = std::max(18, width / 4);
    terminal.put(0, 0, "PASSWORD MANAGER", Style::Title);
    terminal.put(0, 1, "+" + std::string(listWidth - 1, '-') + "+" +
                           std::string(std::max(0, width - listWidth - 1), '-'),
                 Style::Border);
    terminal.put(0, 2, "| Websites", Style::Border);
    const int listTop = 3;
    const int listBottom = height - 3;
    const int visible = std::max(0, listBottom - listTop);
    const std::size_t first =
        selected >= static_cast<std::size_t>(visible)
            ? selected - static_cast<std::size_t>(visible) + 1
            : 0;
    for (int row = 0; row < visible; ++row) {
        const std::size_t index = first + static_cast<std::size_t>(row);
        if (index >= entries.size()) break;
        std::string label = entries[index].site;
        if (label.size() > static_cast<std::size_t>(listWidth - 4)) {
            label.resize(static_cast<std::size_t>(listWidth - 7));
            label += "...";
        }
        if (index == selected && focus == 0) label = "> " + label;
        else label = "  " + label;
        terminal.put(1, listTop + row, label,
                     index == selected && focus == 0 ? Style::Selected : Style::Normal);
    }
    for (int y = 2; y < height - 2; ++y) {
        terminal.put(listWidth, y, "|", Style::Border);
    }
    terminal.put(listWidth + 3, 2, "Select a website and press Space or Enter to reveal credentials.",
                 Style::Muted);
    terminal.put(listWidth + 3, 4, focus == 1 ? "> [ Add entry ]" : "  [ Add entry ]",
                 focus == 1 ? Style::Action : Style::Normal);
    terminal.put(listWidth + 3, 5, focus == 2 ? "> [ Edit selected ]" : "  [ Edit selected ]",
                 focus == 2 ? Style::Action : entries.empty() ? Style::Muted : Style::Normal);
    terminal.put(listWidth + 3, 6, focus == 3 ? "> [ Delete selected ]" : "  [ Delete selected ]",
                 focus == 3 ? Style::Action : entries.empty() ? Style::Muted : Style::Normal);
    terminal.put(listWidth + 3, 8, "Vault file: " + std::string(kVaultFile));
    terminal.put(listWidth + 3, 9, "Master password required to edit or delete.",
                 Style::Muted);
    terminal.put(listWidth + 3, 11,
                 "Color scheme: " + std::string(kColorSchemes[terminal.scheme()].name) +
                     "  (press c to change)",
                 Style::Title);
    terminal.put(0, height - 2, std::string(width, '-'), Style::Border);
    terminal.put(0, height - 3, status, Style::Status);
    terminal.put(listWidth + 3, height - 1,
                 "Tab: focus  arrows/hjkl/wsad: move  Space: select  c: theme  q: quit",
                 Style::Muted);
    terminal.frame();
}

bool chooseTheme(Terminal& terminal) {
    const std::size_t original = terminal.scheme();
    std::size_t selected = original;
    const auto [width, height] = terminal.size();
    const int boxWidth = std::min(std::max(42, width - 8), 58);
    const int boxHeight = static_cast<int>(std::size(kColorSchemes)) + 6;
    const int left = std::max(0, (width - boxWidth) / 2);
    const int top = std::max(0, (height - boxHeight) / 2);
    for (;;) {
        terminal.setScheme(selected);
        terminal.clear();
        terminal.put(left, top, "+" + std::string(boxWidth - 2, '-') + "+",
                     Style::Border);
        terminal.put(left + 2, top + 1, "Choose a color scheme", Style::Title);
        terminal.put(left + 2, top + 2, "Preview the terminal palette:", Style::Muted);
        for (std::size_t i = 0; i < std::size(kColorSchemes); ++i) {
            std::string label = (i == selected ? "> " : "  ");
            label += kColorSchemes[i].name;
            terminal.put(left + 3, top + 3 + static_cast<int>(i), label,
                         i == selected ? Style::Selected : Style::Normal);
            terminal.put(left + boxWidth - 19, top + 3 + static_cast<int>(i),
                         "   SAMPLE   ", Style::Action);
        }
        terminal.put(left + 2, top + boxHeight - 3,
                     "Move: arrows / hjkl / wsad", Style::Muted);
        terminal.put(left + 2, top + boxHeight - 2,
                     "Apply: Space/Enter     Esc: cancel", Style::Muted);
        terminal.put(left, top + boxHeight - 1,
                     "+" + std::string(boxWidth - 2, '-') + "+", Style::Border);
        terminal.frame();

        const KeyPress key = readKey();
        if (key.key == Key::Escape) {
            terminal.setScheme(original);
            return false;
        }
        if (key.key == Key::Up ||
            (key.key == Key::Character &&
             (key.character == 'w' || key.character == 'k'))) {
            selected = (selected + std::size(kColorSchemes) - 1) %
                       std::size(kColorSchemes);
        } else if (key.key == Key::Down ||
                   (key.key == Key::Character &&
                    (key.character == 's' || key.character == 'j'))) {
            selected = (selected + 1) % std::size(kColorSchemes);
        } else if (key.key == Key::Left ||
                   (key.key == Key::Character &&
                    (key.character == 'h' || key.character == 'a'))) {
            selected = (selected + std::size(kColorSchemes) - 1) %
                       std::size(kColorSchemes);
        } else if (key.key == Key::Right ||
                   (key.key == Key::Character &&
                    (key.character == 'l' || key.character == 'd'))) {
            selected = (selected + 1) % std::size(kColorSchemes);
        } else if (key.key == Key::Space || key.key == Key::Enter) {
            saveScheme(selected);
            terminal.setScheme(selected);
            return true;
        }
    }
}

int moveActionFocus(int focus, bool upward) {
    if (focus < 1 || focus > 3) return focus;
    if (upward) return focus == 1 ? 3 : focus - 1;
    return focus == 3 ? 1 : focus + 1;
}

int run() {
    Terminal terminal(loadScheme());
    std::vector<Entry> entries = loadVault();
    std::size_t selected = 0;
    int focus = 0;
    std::string status = entries.empty() ? "No entries yet. Select Add entry to begin."
                                         : std::to_string(entries.size()) + " saved entries.";
    for (;;) {
        drawMain(terminal, entries, selected, focus, status);
        const KeyPress key = readKey();
        if (key.key == Key::Character && (key.character == 'q' || key.character == 'Q')) {
            break;
        } else if (key.key == Key::Character &&
                   (key.character == 'c' || key.character == 'C')) {
            if (chooseTheme(terminal)) status = "Color scheme saved to theme.cfg.";
        }
        if (key.key == Key::Tab) {
            focus = (focus + 1) % 4;
        } else if (key.key == Key::Up ||
                   (key.key == Key::Character &&
                    (key.character == 'w' || key.character == 'k'))) {
            if (focus == 0 && !entries.empty()) {
                selected = selected == 0 ? entries.size() - 1 : selected - 1;
            } else {
                focus = moveActionFocus(focus, true);
            }
        } else if (key.key == Key::Down ||
                   (key.key == Key::Character &&
                    (key.character == 's' || key.character == 'j'))) {
            if (focus == 0) {
                if (!entries.empty()) selected = (selected + 1) % entries.size();
            } else {
                focus = moveActionFocus(focus, false);
            }
        } else if (key.key == Key::Left ||
                   (key.key == Key::Character &&
                    (key.character == 'h' || key.character == 'a'))) {
            focus = (focus + 3) % 4;
        } else if (key.key == Key::Right ||
                   (key.key == Key::Character &&
                    (key.character == 'l' || key.character == 'd'))) {
            focus = (focus + 1) % 4;
        } else if ((key.key == Key::Space || key.key == Key::Enter) &&
                   (focus == 1 || focus == 2 || focus == 3)) {
            if (focus == 1) {
                if (editOrAddEntry(terminal, entries)) status = "Entry saved to vault.dat.";
            } else if (entries.empty()) {
                status = "The vault is empty. Select Add entry to begin.";
            } else if (focus == 2) {
                editSelected(terminal, entries, selected, status);
            } else {
                deleteSelected(terminal, entries, selected, status);
                if (selected >= entries.size() && !entries.empty()) {
                    selected = entries.size() - 1;
                } else if (entries.empty()) {
                    selected = 0;
                    focus = 0;
                }
            }
        } else if ((key.key == Key::Space || key.key == Key::Enter) && focus == 0) {
            if (!entries.empty()) revealCredentials(terminal, entries[selected]);
            else status = "The vault is empty. Select Add entry to begin.";
        }
    }
    return 0;
}

} // namespace

int main() {
    try {
        return run();
    } catch (const std::exception& error) {
        std::cerr << "Password Manager: " << error.what() << '\n';
        return 1;
    }
}
