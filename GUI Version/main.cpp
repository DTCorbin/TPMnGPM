#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <windowsx.h>
#include <bcrypt.h>

#include <algorithm>
#include <array>
#include <cctype>
#include <climits>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <fstream>
#include <iterator>
#include <memory>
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

} // namespace

namespace {

constexpr COLORREF kBackground = RGB(13, 16, 24);
constexpr COLORREF kPanel = RGB(21, 26, 37);
constexpr COLORREF kPanelRaised = RGB(29, 36, 50);
constexpr COLORREF kInput = RGB(16, 21, 31);
constexpr COLORREF kText = RGB(230, 235, 245);
constexpr COLORREF kMuted = RGB(135, 148, 169);
constexpr COLORREF kError = RGB(255, 115, 115);
constexpr COLORREF kSuccess = RGB(111, 220, 166);
constexpr char kGuiThemeFile[] = "gui-theme.cfg";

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
    const auto mark = [](bool passed) { return passed ? "OK" : "--"; };
    return "Strength " + std::to_string(score) + "/5  len:" +
           mark(password.size() >= 12) + " lower:" + mark(lower) +
           " upper:" + mark(upper) + " num:" + mark(digit) +
           " symbol:" + mark(special);
}

std::size_t randomBelow(std::size_t limit) {
    if (limit == 0 || limit > UINT32_MAX) {
        throw std::runtime_error("Invalid random range");
    }
    const std::uint32_t bound = static_cast<std::uint32_t>(limit);
    const std::uint32_t threshold = static_cast<std::uint32_t>(-bound) % bound;
    for (;;) {
        const auto bytes = randomBytes(4);
        const std::uint32_t value = static_cast<std::uint32_t>(bytes[0]) |
                                    (static_cast<std::uint32_t>(bytes[1]) << 8) |
                                    (static_cast<std::uint32_t>(bytes[2]) << 16) |
                                    (static_cast<std::uint32_t>(bytes[3]) << 24);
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

struct Rect {
    int left = 0;
    int top = 0;
    int right = 0;
    int bottom = 0;
};

bool contains(const Rect& rect, int x, int y) {
    return x >= rect.left && x < rect.right && y >= rect.top && y < rect.bottom;
}

struct GuiPalette {
    const char* name;
    COLORREF color;
};

constexpr GuiPalette kPalettes[] = {
    {"Azure", RGB(73, 160, 255)},
    {"Violet", RGB(170, 112, 255)},
    {"Mint", RGB(69, 211, 165)},
    {"Amber", RGB(255, 177, 66)},
    {"Rose", RGB(255, 105, 139)},
};

struct GuiTheme {
    std::size_t palette = 0;
    int glow = 2;
    int intensity = 70;
};

GuiTheme loadGuiTheme() {
    GuiTheme theme;
    const DWORD attributes = GetFileAttributesA(kGuiThemeFile);
    if (attributes == INVALID_FILE_ATTRIBUTES) {
        const DWORD error = GetLastError();
        if (error == ERROR_FILE_NOT_FOUND || error == ERROR_PATH_NOT_FOUND) return theme;
        throw std::runtime_error("Could not inspect gui-theme.cfg");
    }
    std::ifstream input(kGuiThemeFile);
    if (!input) throw std::runtime_error("Could not read gui-theme.cfg");
    std::size_t palette = 0;
    int glow = 2;
    int intensity = 70;
    if (!(input >> palette >> glow) || palette >= std::size(kPalettes) ||
        glow < 0 || glow > 4) {
        throw std::runtime_error("Invalid appearance settings in gui-theme.cfg");
    }
    if (input >> intensity) {
        std::string extra;
        if (input >> extra) {
            throw std::runtime_error("Invalid appearance settings in gui-theme.cfg");
        }
    } else if (!input.eof()) {
        throw std::runtime_error("Invalid appearance settings in gui-theme.cfg");
    }
    if (intensity < 0 || intensity > 100) {
        throw std::runtime_error("Invalid appearance settings in gui-theme.cfg");
    }
    theme.palette = palette;
    theme.glow = glow;
    theme.intensity = intensity;
    return theme;
}

void saveGuiTheme(const GuiTheme& theme) {
    std::ofstream output(kGuiThemeFile, std::ios::trunc);
    if (!output) throw std::runtime_error("Could not open gui-theme.cfg for writing");
    output << theme.palette << ' ' << theme.glow << ' ' << theme.intensity << '\n';
    output.flush();
    if (!output) throw std::runtime_error("Could not write gui-theme.cfg");
}

enum class Screen { Main, Form, Unlock, Reveal, ConfirmDelete, Settings };
enum class EntryAction { View, Edit, Delete };

struct FormState {
    std::string site;
    std::string username;
    std::string password;
    std::string master;
    std::string length = "20";
    bool generate = false;
    bool editing = false;
    int focus = 0;

    void clearSensitive() {
        erase(username);
        erase(password);
        erase(master);
    }
};

struct GlowCache {
    int width = 0;
    int height = 0;
    int shapeWidth = 0;
    int shapeHeight = 0;
    int margin = 0;
    int scale = 2;
    int level = 0;
    COLORREF color = 0;
    HDC dc = nullptr;
    HBITMAP bitmap = nullptr;
    HGDIOBJ originalBitmap = nullptr;

    ~GlowCache() {
        if (dc) {
            if (originalBitmap && originalBitmap != HGDI_ERROR) {
                SelectObject(dc, originalBitmap);
            }
            DeleteDC(dc);
        }
        if (bitmap) DeleteObject(bitmap);
    }
};

struct App {
    static constexpr std::size_t kHoverTargetCount = 128;
    std::vector<Entry> entries;
    std::size_t selected = 0;
    std::size_t firstVisible = 0;
    int focus = 0;
    int dialogFocus = 0;
    int settingsFocus = 0;
    Screen screen = Screen::Main;
    EntryAction action = EntryAction::View;
    FormState form;
    GuiTheme theme = loadGuiTheme();
    GuiTheme originalTheme = theme;
    std::string master;
    std::string username;
    std::string password;
    std::string status;
    std::string error;
    std::string revealMessage;
    bool revealMessageError = false;
    std::uint64_t animationStarted = GetTickCount64();
    HFONT bodyFont = nullptr;
    HFONT titleFont = nullptr;
    HFONT smallFont = nullptr;
    Rect sidebar;
    Rect listRows[64]{};
    std::size_t rowCount = 0;
    Rect mainButtons[3]{};
    Rect formFields[8]{};
    Rect dialogButtons[2]{};
    Rect paletteRects[std::size(kPalettes)]{};
    Rect glowMinus;
    Rect glowPlus;
    Rect intensitySlider;
    POINT mousePosition{-1, -1};
    bool mouseInside = false;
    bool trackingMouse = false;
    bool draggingIntensity = false;
    std::array<double, kHoverTargetCount> hoverAmounts{};
    std::array<bool, kHoverTargetCount> hoverTargets{};
    std::size_t nextHoverTarget = 0;
    std::vector<std::unique_ptr<GlowCache>> glowCaches;

    App() {
        bodyFont = CreateFontA(-17, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                               DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                               CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                               DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
        titleFont = CreateFontA(-27, 0, 0, 0, FW_SEMIBOLD, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
        smallFont = CreateFontA(-13, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE,
                                DEFAULT_CHARSET, OUT_DEFAULT_PRECIS,
                                CLIP_DEFAULT_PRECIS, CLEARTYPE_QUALITY,
                                DEFAULT_PITCH | FF_DONTCARE, "Segoe UI");
        status = entries.empty() ? "Your vault is ready for its first entry."
                                 : std::to_string(entries.size()) + " saved entries";
    }

    ~App() {
        form.clearSensitive();
        erase(master);
        erase(username);
        erase(password);
        if (bodyFont) DeleteObject(bodyFont);
        if (titleFont) DeleteObject(titleFont);
        if (smallFont) DeleteObject(smallFont);
    }

    COLORREF accent() const { return kPalettes[theme.palette].color; }

    void setScreen(Screen next) {
        screen = next;
        animationStarted = GetTickCount64();
    }

    void clearDialogSecrets() {
        form.clearSensitive();
        erase(master);
        erase(username);
        erase(password);
        error.clear();
        revealMessage.clear();
        revealMessageError = false;
    }
};

COLORREF blend(COLORREF from, COLORREF to, double amount) {
    amount = std::clamp(amount, 0.0, 1.0);
    const auto channel = [amount](int a, int b) {
        return static_cast<BYTE>(a + (b - a) * amount);
    };
    return RGB(channel(GetRValue(from), GetRValue(to)),
               channel(GetGValue(from), GetGValue(to)),
               channel(GetBValue(from), GetBValue(to)));
}

double registerHover(App& app, const Rect& rect) {
    if (app.nextHoverTarget >= app.hoverTargets.size()) return 0.0;
    const std::size_t id = app.nextHoverTarget++;
    app.hoverTargets[id] =
        app.mouseInside && contains(rect, app.mousePosition.x, app.mousePosition.y);
    return app.hoverAmounts[id];
}

void fillRect(HDC dc, const Rect& rect, COLORREF color, int radius = 10) {
    HBRUSH brush = CreateSolidBrush(color);
    HPEN pen = CreatePen(PS_SOLID, 1, color);
    HGDIOBJ oldBrush = SelectObject(dc, brush);
    HGDIOBJ oldPen = SelectObject(dc, pen);
    RoundRect(dc, rect.left, rect.top, rect.right, rect.bottom, radius, radius);
    SelectObject(dc, oldBrush);
    SelectObject(dc, oldPen);
    DeleteObject(brush);
    DeleteObject(pen);
}

std::unique_ptr<GlowCache> createGlowCache(HDC reference, int shapeWidth,
                                           int shapeHeight, COLORREF color,
                                           int level) {
    constexpr int scale = 2;
    const double sigma = (1.5 + std::min(level, 4) * 1.2) / scale;
    const int radius = static_cast<int>(std::ceil(sigma * 3.0));
    const int margin = radius + 2;
    const int scaledShapeWidth = (shapeWidth + scale - 1) / scale;
    const int scaledShapeHeight = (shapeHeight + scale - 1) / scale;
    const int width = scaledShapeWidth + margin * 2;
    const int height = scaledShapeHeight + margin * 2;
    const std::size_t pixelCount = static_cast<std::size_t>(width) * height;
    std::vector<float> mask(pixelCount, 0.0f);
    std::vector<float> horizontal(pixelCount, 0.0f);
    std::vector<float> blurred(pixelCount, 0.0f);
    std::vector<float> kernel(static_cast<std::size_t>(radius * 2 + 1));
    float kernelTotal = 0.0f;
    for (int offset = -radius; offset <= radius; ++offset) {
        const double distance = static_cast<double>(offset) / sigma;
        const float weight = static_cast<float>(std::exp(-0.5 * distance * distance));
        kernel[static_cast<std::size_t>(offset + radius)] = weight;
        kernelTotal += weight;
    }
    for (float& weight : kernel) weight /= kernelTotal;

    auto cache = std::make_unique<GlowCache>();
    cache->width = width;
    cache->height = height;
    cache->shapeWidth = shapeWidth;
    cache->shapeHeight = shapeHeight;
    cache->margin = margin;
    cache->scale = scale;
    cache->level = level;
    cache->color = color;

    BITMAPINFO info{};
    info.bmiHeader.biSize = sizeof(info.bmiHeader);
    info.bmiHeader.biWidth = width;
    info.bmiHeader.biHeight = -height;
    info.bmiHeader.biPlanes = 1;
    info.bmiHeader.biBitCount = 32;
    info.bmiHeader.biCompression = BI_RGB;
    void* dibBits = nullptr;
    cache->bitmap =
        CreateDIBSection(reference, &info, DIB_RGB_COLORS, &dibBits, nullptr, 0);
    if (!cache->bitmap || !dibBits) return nullptr;
    cache->dc = CreateCompatibleDC(reference);
    if (!cache->dc) return nullptr;
    cache->originalBitmap = SelectObject(cache->dc, cache->bitmap);
    if (!cache->originalBitmap || cache->originalBitmap == HGDI_ERROR) return nullptr;
    std::memset(dibBits, 0, pixelCount * 4);
    HPEN pen = CreatePen(PS_SOLID, 2, RGB(255, 255, 255));
    if (!pen) return nullptr;
    HGDIOBJ oldPen = SelectObject(cache->dc, pen);
    HGDIOBJ oldBrush = SelectObject(cache->dc, GetStockObject(HOLLOW_BRUSH));
    const int corner = 20 / scale;
    RoundRect(cache->dc, margin, margin, margin + scaledShapeWidth,
              margin + scaledShapeHeight, corner, corner);
    SelectObject(cache->dc, oldBrush);
    SelectObject(cache->dc, oldPen);
    DeleteObject(pen);
    GdiFlush();

    const auto* maskPixels = static_cast<const unsigned char*>(dibBits);
    for (std::size_t i = 0; i < pixelCount; ++i) {
        mask[i] = maskPixels[i * 4] / 255.0f;
    }
    for (int y = 0; y < height; ++y) {
        for (int x = 0; x < width; ++x) {
            float value = 0.0f;
            for (int offset = -radius; offset <= radius; ++offset) {
                const int sourceX = x + offset;
                if (sourceX >= 0 && sourceX < width) {
                    value += mask[static_cast<std::size_t>(y) * width + sourceX] *
                             kernel[static_cast<std::size_t>(offset + radius)];
                }
            }
            horizontal[static_cast<std::size_t>(y) * width + x] = value;
        }
    }
    for (int y = 0; y < height; ++y) {
        for (int x = 0; x < width; ++x) {
            float value = 0.0f;
            for (int offset = -radius; offset <= radius; ++offset) {
                const int sourceY = y + offset;
                if (sourceY >= 0 && sourceY < height) {
                    value += horizontal[static_cast<std::size_t>(sourceY) * width + x] *
                             kernel[static_cast<std::size_t>(offset + radius)];
                }
            }
            blurred[static_cast<std::size_t>(y) * width + x] = value;
        }
    }

    auto* outputPixels = static_cast<unsigned char*>(dibBits);
    for (std::size_t i = 0; i < pixelCount; ++i) {
        const double alphaValue =
            std::clamp(static_cast<double>(blurred[i]) * 3.5, 0.0, 1.0);
        const auto alpha = static_cast<unsigned char>(alphaValue * 255.0);
        outputPixels[i * 4] =
            static_cast<unsigned char>(GetBValue(color) * alphaValue);
        outputPixels[i * 4 + 1] =
            static_cast<unsigned char>(GetGValue(color) * alphaValue);
        outputPixels[i * 4 + 2] =
            static_cast<unsigned char>(GetRValue(color) * alphaValue);
        outputPixels[i * 4 + 3] = alpha;
    }
    GdiFlush();
    return cache;
}

GlowCache* findGlowCache(App& app, HDC reference, int shapeWidth,
                        int shapeHeight, COLORREF color, int level) {
    for (const auto& cache : app.glowCaches) {
        if (cache->shapeWidth == shapeWidth && cache->shapeHeight == shapeHeight &&
            cache->color == color && cache->level == level) {
            return cache.get();
        }
    }
    if (app.glowCaches.size() >= 32) app.glowCaches.erase(app.glowCaches.begin());
    auto cache = createGlowCache(reference, shapeWidth, shapeHeight, color, level);
    if (!cache) return nullptr;
    app.glowCaches.push_back(std::move(cache));
    return app.glowCaches.back().get();
}

void drawGlow(HDC dc, App& app, const Rect& rect, COLORREF color, int level,
              double animation, double intensity) {
    const double opacity = intensity * app.theme.intensity / 100.0;
    if (opacity <= 0.01 || level <= 0) return;
    const int shapeWidth = rect.right - rect.left;
    const int shapeHeight = rect.bottom - rect.top;
    if (shapeWidth <= 0 || shapeHeight <= 0) return;
    GlowCache* cache =
        findGlowCache(app, dc, shapeWidth, shapeHeight, color, level);
    if (!cache) return;

    const double pulse = 0.92 + 0.06 * std::sin(animation);
    BLENDFUNCTION blendFunction{AC_SRC_OVER, 0,
                                static_cast<BYTE>(255.0 * opacity * pulse),
                                AC_SRC_ALPHA};
    AlphaBlend(dc, rect.left - cache->margin * cache->scale,
               rect.top - cache->margin * cache->scale,
               cache->width * cache->scale, cache->height * cache->scale,
               cache->dc, 0, 0, cache->width, cache->height, blendFunction);
}

void drawText(HDC dc, HFONT font, const std::string& value, Rect rect,
              COLORREF color, UINT flags = DT_LEFT | DT_VCENTER | DT_SINGLELINE) {
    RECT nativeRect{rect.left, rect.top, rect.right, rect.bottom};
    HGDIOBJ oldFont = SelectObject(dc, font);
    SetBkMode(dc, TRANSPARENT);
    SetTextColor(dc, color);
    DrawTextA(dc, value.c_str(), static_cast<int>(value.size()), &nativeRect, flags);
    SelectObject(dc, oldFont);
}

void drawButton(HDC dc, App& app, Rect rect, const std::string& label,
                bool selected, bool primary, double animation) {
    const double hovered = registerHover(app, rect);
    const double glow = std::max(selected ? 1.0 : 0.0, hovered * 0.82);
    const COLORREF background = primary
                                    ? blend(kPanelRaised, app.accent(),
                                            selected ? 0.44 : 0.22 + hovered * 0.12)
                                    : blend(kPanel, app.accent(),
                                            selected ? 0.22 : hovered * 0.09);
    fillRect(dc, rect, background);
    drawGlow(dc, app, rect, app.accent(), app.theme.glow, animation, glow);
    drawText(dc, app.bodyFont, label,
             {rect.left + 12, rect.top, rect.right - 12, rect.bottom},
             selected || primary ? kText : kMuted, DT_CENTER | DT_VCENTER | DT_SINGLELINE);
}

double animationProgress(const App& app) {
    const double elapsed = static_cast<double>(GetTickCount64() - app.animationStarted);
    const double progress = std::clamp(elapsed / 190.0, 0.0, 1.0);
    return 1.0 - std::pow(1.0 - progress, 3.0);
}

double animationPhase() {
    return static_cast<double>(GetTickCount64() % 2400) * 0.0026;
}

void drawMain(HDC dc, App& app, int width, int height) {
    RECT background{0, 0, width, height};
    HBRUSH backgroundBrush = CreateSolidBrush(kBackground);
    FillRect(dc, &background, backgroundBrush);
    DeleteObject(backgroundBrush);
    const int sidebarWidth = std::clamp(width / 4, 240, 310);
    app.sidebar = {0, 0, sidebarWidth, height};
    fillRect(dc, app.sidebar, kPanel, 0);

    drawText(dc, app.titleFont, "NIGHT VAULT", {32, 25, sidebarWidth - 20, 62},
             app.accent());
    drawText(dc, app.smallFont, "LOCAL PASSWORD MANAGER",
             {33, 64, sidebarWidth - 20, 88}, kMuted);
    drawText(dc, app.bodyFont, "WEBSITES",
             {28, 112, sidebarWidth - 24, 142}, kMuted);

    app.rowCount = 0;
    const int listBottom = height - 108;
    const int visibleRows = std::max(0, (listBottom - 154) / 46);
    if (app.firstVisible > app.entries.size()) app.firstVisible = 0;
    if (app.selected < app.firstVisible) app.firstVisible = app.selected;
    if (visibleRows > 0 && app.selected >= app.firstVisible +
                                                   static_cast<std::size_t>(visibleRows)) {
        app.firstVisible = app.selected - static_cast<std::size_t>(visibleRows) + 1;
    }
    const std::size_t shown = std::min<std::size_t>(
        static_cast<std::size_t>(visibleRows), app.entries.size() - app.firstVisible);
    for (std::size_t i = 0; i < shown && i < std::size(app.listRows); ++i) {
        const std::size_t index = app.firstVisible + i;
        const Rect row{16, 152 + static_cast<int>(i) * 46, sidebarWidth - 16,
                       192 + static_cast<int>(i) * 46};
        app.listRows[i] = row;
        ++app.rowCount;
        const bool selected = index == app.selected && app.focus == 0;
        const double hovered = registerHover(app, row);
        fillRect(dc, row, blend(kPanel, app.accent(),
                                selected ? 0.18 : hovered * 0.08));
        drawGlow(dc, app, row, app.accent(), app.theme.glow, animationPhase(),
                 std::max(selected ? 1.0 : 0.0, hovered * 0.82));
        std::string label = app.entries[index].site;
        if (label.size() > 25) label = label.substr(0, 22) + "...";
        drawText(dc, app.bodyFont, label,
                 {row.left + 14, row.top, row.right - 9, row.bottom},
                 index == app.selected ? kText : kMuted);
    }
    if (app.entries.empty()) {
        drawText(dc, app.smallFont, "No saved websites yet.",
                 {28, 158, sidebarWidth - 20, 188}, kMuted);
    }
    drawButton(dc, app, {20, height - 76, sidebarWidth - 20, height - 30},
               "+  Add website", app.focus == 1, true, animationPhase());

    RECT divider{sidebarWidth, 0, sidebarWidth + 1, height};
    HBRUSH dividerBrush = CreateSolidBrush(RGB(44, 53, 69));
    FillRect(dc, &divider, dividerBrush);
    DeleteObject(dividerBrush);

    drawText(dc, app.smallFont,
             "AES-256-GCM     |     PBKDF2-SHA-256     |     ENCRYPTED ON DISK",
             {sidebarWidth + 40, 35, width - 190, 62}, kMuted);
    drawButton(dc, app, {width - 148, 25, width - 36, 66}, "Settings",
               app.focus == 5, false, animationPhase());

    drawText(dc, app.titleFont, "Your vault",
             {sidebarWidth + 40, 108, width - 45, 154}, kText);
    drawText(dc, app.bodyFont,
             app.entries.empty()
                 ? "Add an entry to start building your encrypted vault."
                 : std::to_string(app.entries.size()) +
                       (app.entries.size() == 1 ? " saved website" : " saved websites"),
             {sidebarWidth + 42, 154, width - 45, 184}, kMuted);

    const int contentLeft = sidebarWidth + 40;
    const int buttonTop = 218;
    const int buttonWidth = std::min(190, std::max(145, (width - sidebarWidth - 116) / 3));
    const std::string labels[] = {"View credentials", "Edit entry", "Delete entry"};
    for (int i = 0; i < 3; ++i) {
        const Rect rect{contentLeft + i * (buttonWidth + 16), buttonTop,
                        contentLeft + i * (buttonWidth + 16) + buttonWidth,
                        buttonTop + 50};
        app.mainButtons[i] = rect;
        const bool enabled = !app.entries.empty();
        drawButton(dc, app, rect, labels[i], app.focus == i + 2,
                   i == 0, animationPhase());
        if (!enabled) {
            fillRect(dc, rect, blend(kPanel, kBackground, 0.48));
            drawText(dc, app.bodyFont, labels[i],
                     {rect.left + 8, rect.top, rect.right - 8, rect.bottom}, kMuted,
                     DT_CENTER | DT_VCENTER | DT_SINGLELINE);
        }
    }

    const Rect card{contentLeft, 312, width - 40, std::min(height - 112, 466)};
    fillRect(dc, card, kPanel, 16);
    drawText(dc, app.bodyFont, "Keep your vault protected",
             {card.left + 24, card.top + 22, card.right - 20, card.top + 52}, app.accent());
    drawText(dc, app.smallFont,
             "Website names are visible in the list. Usernames and passwords are",
             {card.left + 24, card.top + 65, card.right - 20, card.top + 91}, kMuted);
    drawText(dc, app.smallFont, "encrypted with a unique salt and nonce per entry.",
             {card.left + 24, card.top + 88, card.right - 20, card.top + 114}, kMuted);
    drawText(dc, app.smallFont, "Use a strong, unique master password for each entry.",
             {card.left + 24, card.top + 124, card.right - 20, card.top + 150}, kMuted);

    drawText(dc, app.smallFont, app.status,
             {contentLeft, height - 54, width - 32, height - 26},
             app.error.empty() ? kSuccess : kError);
    drawText(dc, app.smallFont, "Tab / arrows: navigate     Enter / Space: select     Esc: quit",
             {contentLeft, height - 28, width - 32, height - 8}, kMuted);
}

Rect modalRect(int width, int height, int requestedWidth, int requestedHeight) {
    const int modalWidth = std::min(requestedWidth, std::max(360, width - 32));
    const int modalHeight = std::min(requestedHeight, std::max(300, height - 32));
    const int left = (width - modalWidth) / 2;
    const int top = (height - modalHeight) / 2;
    return {left, top, left + modalWidth, top + modalHeight};
}

void drawModalBase(HDC dc, App& app, int width, int height, const std::string& title,
                   Rect& box, int requestedHeight) {
    HBRUSH shade = CreateSolidBrush(blend(kBackground, RGB(0, 0, 0), 0.38));
    RECT area{0, 0, width, height};
    FillRect(dc, &area, shade);
    DeleteObject(shade);
    const double progress = animationProgress(app);
    const int boxHeight = static_cast<int>(requestedHeight * progress);
    box = modalRect(width, height, 600, boxHeight);
    if (boxHeight < 90) return;
    fillRect(dc, box, kPanel, 18);
    drawText(dc, app.titleFont, title,
             {box.left + 28, box.top + 22, box.right - 24, box.top + 62}, app.accent());
}

void drawField(HDC dc, App& app, const Rect& rect, const std::string& label,
               const std::string& value, bool selected, bool secret = false) {
    const double hovered = registerHover(app, rect);
    drawText(dc, app.smallFont, label,
             {rect.left, rect.top - 20, rect.right, rect.top - 2}, kMuted);
    fillRect(dc, rect, blend(kInput, app.accent(), hovered * 0.07));
    drawGlow(dc, app, rect, app.accent(), app.theme.glow, animationPhase(),
             std::max(selected ? 1.0 : 0.0, hovered * 0.82));
    const std::string display = secret ? masked(value) : value;
    drawText(dc, app.bodyFont, display,
             {rect.left + 12, rect.top, rect.right - 12, rect.bottom},
             value.empty() ? kMuted : kText);
}

void drawForm(HDC dc, App& app, int width, int height) {
    Rect box;
    drawModalBase(dc, app, width, height,
                  app.form.editing ? "Edit password entry" : "Add password entry",
                  box, 570);
    if (animationProgress(app) < 0.7) return;
    const int left = box.left + 32;
    const int right = box.right - 32;
    const int fieldWidth = right - left;
    const int top = box.top + 110;
    const int rowHeight = 42;
    const std::string labels[] = {"Website", "Username", "Password",
                                  "Generate a strong password", "Password length (4-128)",
                                  "Master password"};
    std::string* values[] = {&app.form.site, &app.form.username, &app.form.password,
                             nullptr, &app.form.length, &app.form.master};
    for (int i = 0; i < 6; ++i) {
        const Rect rect{left, top + i * 58, right, top + i * 58 + rowHeight};
        app.formFields[i] = rect;
        if (i == 3) {
            fillRect(dc, rect, app.form.generate ? blend(kPanelRaised, app.accent(), 0.24)
                                                 : kInput);
            drawGlow(dc, app, rect, app.accent(), app.theme.glow, animationPhase(),
                     app.form.focus == i);
            drawText(dc, app.bodyFont,
                     std::string(app.form.generate ? "[x]  " : "[ ]  ") + labels[i],
                     {rect.left + 12, rect.top, rect.right - 12, rect.bottom},
                     app.form.focus == i ? kText : kMuted);
        } else {
            drawField(dc, app, rect, labels[i], *values[i], app.form.focus == i,
                      i == 2 || i == 5);
        }
    }
    app.formFields[6] = {left, box.bottom - 68, left + fieldWidth / 2,
                         box.bottom - 24};
    app.formFields[7] = {right - 150, box.bottom - 68, right, box.bottom - 24};
    drawText(dc, app.smallFont, strength(app.form.password),
             {left, top + 6 * 58 - 9, right, top + 6 * 58 + 13}, app.accent());
    if (!app.error.empty()) {
        drawText(dc, app.smallFont, app.error,
                 {left, top + 6 * 58 + 14, right, top + 6 * 58 + 36}, kError);
    }
    drawButton(dc, app, app.formFields[6], "Cancel", app.form.focus == 6, false,
               animationPhase());
    drawButton(dc, app, app.formFields[7],
               app.form.editing ? "Save changes" : "Save entry",
               app.form.focus == 7, true, animationPhase());
}

void drawUnlock(HDC dc, App& app, int width, int height) {
    Rect box;
    drawModalBase(dc, app, width, height, "Unlock this entry", box, 330);
    if (animationProgress(app) < 0.7) return;
    const int left = box.left + 32;
    const int right = box.right - 32;
    const Rect field{left, box.top + 126, right, box.top + 170};
    app.formFields[0] = field;
    drawText(dc, app.bodyFont, "Website: " + app.entries[app.selected].site,
             {left, box.top + 82, right, box.top + 108}, kMuted);
    drawField(dc, app, field, "Master password", app.master,
              app.dialogFocus == 0, true);
    if (!app.error.empty()) {
        drawText(dc, app.smallFont, app.error,
                 {left, box.top + 183, right, box.top + 210}, kError);
    }
    app.dialogButtons[0] = {right - 154, box.bottom - 72, right, box.bottom - 28};
    app.dialogButtons[1] = {left, box.bottom - 72, left + 120, box.bottom - 28};
    drawButton(dc, app, app.dialogButtons[0], "Continue", app.dialogFocus == 1, true,
               animationPhase());
    drawButton(dc, app, app.dialogButtons[1], "Cancel", app.dialogFocus == 2, false,
               animationPhase());
}

void drawReveal(HDC dc, App& app, int width, int height) {
    Rect box;
    drawModalBase(dc, app, width, height, "Saved credentials", box, 390);
    if (animationProgress(app) < 0.7) return;
    const int left = box.left + 32;
    const int right = box.right - 32;
    drawText(dc, app.bodyFont, app.entries[app.selected].site,
             {left, box.top + 90, right, box.top + 122}, app.accent());
    drawText(dc, app.smallFont, "USERNAME",
             {left, box.top + 143, right, box.top + 164}, kMuted);
    drawText(dc, app.bodyFont, app.username,
             {left, box.top + 164, right, box.top + 197}, kText);
    drawText(dc, app.smallFont, "PASSWORD",
             {left, box.top + 210, right, box.top + 231}, kMuted);
    drawText(dc, app.bodyFont, app.password,
             {left, box.top + 232, right, box.top + 266}, kText);
    if (!app.revealMessage.empty()) {
        drawText(dc, app.smallFont, app.revealMessage,
                 {left, box.top + 274, right, box.top + 300},
                 app.revealMessageError ? kError : kSuccess);
    }
    app.dialogButtons[0] = {left, box.bottom - 68, left + 170, box.bottom - 26};
    app.dialogButtons[1] = {right - 152, box.bottom - 68, right, box.bottom - 26};
    drawButton(dc, app, app.dialogButtons[0], "Copy password",
               app.dialogFocus == 0, true, animationPhase());
    drawButton(dc, app, app.dialogButtons[1], "Done",
               app.dialogFocus == 1, false, animationPhase());
}

struct GlobalMemory {
    HGLOBAL value = nullptr;
    ~GlobalMemory() {
        if (value) GlobalFree(value);
    }
    HGLOBAL release() {
        HGLOBAL released = value;
        value = nullptr;
        return released;
    }
};

struct ClipboardSession {
    explicit ClipboardSession(HWND owner) {
        if (!OpenClipboard(owner)) {
            throw std::runtime_error("Could not open the Windows clipboard");
        }
    }
    ~ClipboardSession() { CloseClipboard(); }
};

void copyPasswordToClipboard(HWND owner, App& app) {
    if (app.password.size() > static_cast<std::size_t>(INT_MAX - 1)) {
        throw std::runtime_error("Password is too long to copy");
    }
    const int inputLength = static_cast<int>(app.password.size());
    const int wideLength = MultiByteToWideChar(
        CP_UTF8, MB_ERR_INVALID_CHARS, app.password.data(), inputLength,
        nullptr, 0);
    if (wideLength == 0) {
        throw std::runtime_error("Password could not be converted to clipboard text");
    }
    std::wstring clipboardText(static_cast<std::size_t>(wideLength) + 1, L'\0');
    if (MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, app.password.data(),
                            inputLength, clipboardText.data(), wideLength) != wideLength) {
        throw std::runtime_error("Password could not be converted to clipboard text");
    }

    GlobalMemory memory;
    memory.value = GlobalAlloc(GMEM_MOVEABLE,
                               clipboardText.size() * sizeof(wchar_t));
    if (!memory.value) throw std::runtime_error("Could not allocate clipboard memory");
    void* destination = GlobalLock(memory.value);
    if (!destination) throw std::runtime_error("Could not lock clipboard memory");
    std::memcpy(destination, clipboardText.data(),
                clipboardText.size() * sizeof(wchar_t));
    GlobalUnlock(memory.value);

    ClipboardSession clipboard(owner);
    if (!EmptyClipboard()) {
        throw std::runtime_error("Could not clear the Windows clipboard");
    }
    if (!SetClipboardData(CF_UNICODETEXT, memory.value)) {
        throw std::runtime_error("Could not copy the password to the clipboard");
    }
    memory.release();
    app.revealMessage = "Copied. It stays on the clipboard until replaced.";
    app.revealMessageError = false;
}

void handleCopyPassword(HWND owner, App& app) {
    try {
        copyPasswordToClipboard(owner, app);
    } catch (const std::exception& error) {
        app.revealMessage = error.what();
        app.revealMessageError = true;
    }
}

void drawConfirmDelete(HDC dc, App& app, int width, int height) {
    Rect box;
    drawModalBase(dc, app, width, height, "Delete this entry?", box, 280);
    if (animationProgress(app) < 0.7) return;
    const int left = box.left + 32;
    const int right = box.right - 32;
    drawText(dc, app.bodyFont,
             "Permanently remove " + app.entries[app.selected].site + " from your vault?",
             {left, box.top + 105, right, box.top + 150}, kText,
             DT_LEFT | DT_WORDBREAK);
    if (!app.error.empty()) {
        drawText(dc, app.smallFont, app.error,
                 {left, box.top + 158, right, box.top + 184}, kError);
    }
    app.dialogButtons[0] = {right - 154, box.bottom - 72, right, box.bottom - 28};
    app.dialogButtons[1] = {left, box.bottom - 72, left + 120, box.bottom - 28};
    drawButton(dc, app, app.dialogButtons[0], "Delete", app.dialogFocus == 0, true,
               animationPhase());
    drawButton(dc, app, app.dialogButtons[1], "Cancel", app.dialogFocus == 1, false,
               animationPhase());
}

void drawSettings(HDC dc, App& app, int width, int height) {
    Rect box;
    drawModalBase(dc, app, width, height, "Appearance", box, 430);
    if (animationProgress(app) < 0.7) return;
    const int left = box.left + 32;
    drawText(dc, app.bodyFont, "Glow color",
             {left, box.top + 92, box.right - 32, box.top + 120}, kMuted);
    if (!app.error.empty()) {
        drawText(dc, app.smallFont, app.error,
                 {left, box.top + 66, box.right - 32, box.top + 88}, kError);
    }
    for (std::size_t i = 0; i < std::size(kPalettes); ++i) {
        const int x = left + static_cast<int>(i) * 100;
        app.paletteRects[i] = {x, box.top + 132, x + 84, box.top + 176};
        const double hovered = registerHover(app, app.paletteRects[i]);
        fillRect(dc, app.paletteRects[i], kPanelRaised);
        const bool selected = i == app.theme.palette;
        drawGlow(dc, app, app.paletteRects[i], kPalettes[i].color, app.theme.glow,
                 animationPhase(),
                 std::max(selected || app.settingsFocus == static_cast<int>(i) ? 1.0 : 0.0,
                          hovered * 0.82));
        HPEN pen = CreatePen(PS_SOLID, selected ? 3 : 1, kPalettes[i].color);
        HGDIOBJ oldPen = SelectObject(dc, pen);
        HGDIOBJ oldBrush = SelectObject(dc, GetStockObject(HOLLOW_BRUSH));
        RoundRect(dc, app.paletteRects[i].left, app.paletteRects[i].top,
                  app.paletteRects[i].right, app.paletteRects[i].bottom, 8, 8);
        SelectObject(dc, oldBrush);
        SelectObject(dc, oldPen);
        DeleteObject(pen);
        drawText(dc, app.smallFont, kPalettes[i].name,
                 {x, box.top + 178, x + 84, box.top + 200}, selected ? kText : kMuted,
                 DT_CENTER | DT_VCENTER | DT_SINGLELINE);
    }
    drawText(dc, app.bodyFont, "Blur spread",
             {left, box.top + 220, left + 180, box.top + 252}, kMuted);
    app.glowMinus = {box.right - 230, box.top + 214, box.right - 188, box.top + 256};
    app.glowPlus = {box.right - 92, box.top + 214, box.right - 50, box.top + 256};
    drawButton(dc, app, app.glowMinus, "-", app.settingsFocus == 5, false,
               animationPhase());
    drawButton(dc, app, app.glowPlus, "+", app.settingsFocus == 6, false,
               animationPhase());
    drawText(dc, app.bodyFont, std::to_string(app.theme.glow),
             {box.right - 176, box.top + 214, box.right - 104, box.top + 256},
             app.accent(), DT_CENTER | DT_VCENTER | DT_SINGLELINE);

    drawText(dc, app.bodyFont,
             "Glow intensity: " + std::to_string(app.theme.intensity) + "%",
             {left, box.top + 266, box.right - 32, box.top + 292}, kMuted);
    app.intensitySlider = {left, box.top + 296, box.right - 32, box.top + 326};
    const double sliderHovered = registerHover(app, app.intensitySlider);
    const Rect track{app.intensitySlider.left + 8, box.top + 307,
                     app.intensitySlider.right - 8, box.top + 315};
    fillRect(dc, track, kPanelRaised, 8);
    const int thumbX = track.left +
                       (track.right - track.left) * app.theme.intensity / 100;
    if (thumbX > track.left) {
        fillRect(dc, {track.left, track.top, thumbX, track.bottom}, app.accent(), 8);
    }
    const Rect thumb{thumbX - 8, box.top + 298, thumbX + 8, box.top + 324};
    fillRect(dc, thumb, app.accent(), 14);
    drawGlow(dc, app, thumb, app.accent(), app.theme.glow, animationPhase(),
             std::max(app.settingsFocus == 7 ? 1.0 : 0.0, sliderHovered * 0.82));

    drawText(dc, app.smallFont,
             "Tab/arrows: navigate   +/-: spread   Enter: select   Esc: cancel",
             {left, box.bottom - 96, box.right - 32, box.bottom - 72}, kMuted);
    app.dialogButtons[0] = {box.right - 152, box.bottom - 66, box.right - 32,
                            box.bottom - 24};
    drawButton(dc, app, app.dialogButtons[0], "Done", app.settingsFocus == 8, true,
               animationPhase());
}

void paint(HDC dc, App& app, int width, int height) {
    if (app.screen == Screen::Main) drawMain(dc, app, width, height);
    else if (app.screen == Screen::Form) drawForm(dc, app, width, height);
    else if (app.screen == Screen::Unlock) drawUnlock(dc, app, width, height);
    else if (app.screen == Screen::Reveal) drawReveal(dc, app, width, height);
    else if (app.screen == Screen::ConfirmDelete) drawConfirmDelete(dc, app, width, height);
    else drawSettings(dc, app, width, height);
}

void keepSelectionVisible(App& app, int clientHeight) {
    const std::size_t visible =
        static_cast<std::size_t>(std::max(1, (clientHeight - 262) / 46));
    if (app.selected < app.firstVisible) app.firstVisible = app.selected;
    if (app.selected >= app.firstVisible + visible) {
        app.firstVisible = app.selected - visible + 1;
    }
}

void startForm(App& app, bool editing, const std::string& site = {},
               const std::string& username = {}, const std::string& password = {},
               const std::string& master = {}) {
    std::string savedSite = site;
    std::string savedUsername = username;
    std::string savedPassword = password;
    std::string savedMaster = master;
    app.clearDialogSecrets();
    app.form.site = std::move(savedSite);
    app.form.username = std::move(savedUsername);
    app.form.password = std::move(savedPassword);
    app.form.master = std::move(savedMaster);
    erase(savedUsername);
    erase(savedPassword);
    erase(savedMaster);
    app.form.editing = editing;
    app.form.generate = false;
    app.form.focus = 0;
    app.error.clear();
    app.setScreen(Screen::Form);
}

void updateGeneratedPassword(App& app) {
    std::size_t length = 0;
    try {
        length = std::stoul(app.form.length);
    } catch (const std::exception&) {
        erase(app.form.password);
        app.error = "Password length must be 4-128.";
        return;
    }
    if (length < 4 || length > 128) {
        erase(app.form.password);
        app.error = "Password length must be 4-128.";
        return;
    }
    try {
        erase(app.form.password);
        app.form.password = generatePassword(length);
        app.error.clear();
    } catch (const std::exception& error) {
        erase(app.form.password);
        app.error = error.what();
    }
}

void beginUnlock(App& app, EntryAction action) {
    app.clearDialogSecrets();
    app.action = action;
    app.dialogFocus = 0;
    app.error.clear();
    app.setScreen(Screen::Unlock);
}

void closeDialog(App& app) {
    app.clearDialogSecrets();
    app.setScreen(Screen::Main);
}

void saveForm(App& app) {
    if (app.form.generate) {
        try {
            const std::size_t length = std::stoul(app.form.length);
            if (length < 4 || length > 128 || app.form.password.size() != length) {
                app.error = "Password length must be 4-128.";
                return;
            }
        } catch (const std::exception&) {
            app.error = "Password length must be 4-128.";
            return;
        }
    }
    if (app.form.site.empty() || app.form.username.empty() ||
        app.form.password.empty() || app.form.master.empty()) {
        app.error = "Website, username, password, and master password are required.";
        return;
    }
    try {
        Entry entry = encryptEntry(app.form.site, app.form.username,
                                   app.form.password, app.form.master);
        std::vector<Entry> updated = app.entries;
        if (app.form.editing) updated[app.selected] = std::move(entry);
        else updated.push_back(std::move(entry));
        saveVault(updated);
        app.entries.swap(updated);
        app.status = app.form.editing ? "Entry updated in vault.dat."
                                      : "Entry saved to vault.dat.";
        app.error.clear();
        app.clearDialogSecrets();
        app.setScreen(Screen::Main);
    } catch (const std::exception& error) {
        app.error = error.what();
    }
}

void submitUnlock(App& app) {
    if (app.master.empty()) {
        app.error = "Enter the master password.";
        return;
    }
    try {
        auto credentials = decryptEntry(app.entries[app.selected], app.master);
        app.username = std::move(credentials.first);
        app.password = std::move(credentials.second);
        if (app.action == EntryAction::View) {
            app.dialogFocus = 0;
            app.revealMessage.clear();
            app.revealMessageError = false;
            app.setScreen(Screen::Reveal);
        } else if (app.action == EntryAction::Edit) {
            std::string existingMaster = std::move(app.master);
            startForm(app, true, app.entries[app.selected].site, app.username,
                      app.password, existingMaster);
            erase(existingMaster);
        } else {
            erase(app.master);
            erase(app.username);
            erase(app.password);
            app.setScreen(Screen::ConfirmDelete);
        }
    } catch (const std::exception& error) {
        app.error = error.what();
        erase(app.master);
    }
}

void deleteEntry(App& app) {
    try {
        std::vector<Entry> updated = app.entries;
        updated.erase(updated.begin() + static_cast<std::ptrdiff_t>(app.selected));
        saveVault(updated);
        app.entries.swap(updated);
        if (app.selected >= app.entries.size() && !app.entries.empty()) {
            app.selected = app.entries.size() - 1;
        }
        app.status = "Entry deleted from vault.dat.";
        app.error.clear();
        closeDialog(app);
    } catch (const std::exception& error) {
        app.error = error.what();
    }
}

void cycleMainFocus(App& app, bool backwards) {
    app.focus = (app.focus + (backwards ? 5 : 1)) % 6;
}

void handleMainKey(App& app, HWND window, WPARAM key) {
    if (key == VK_TAB) {
        cycleMainFocus(app, (GetKeyState(VK_SHIFT) & 0x8000) != 0);
    } else if (key == VK_UP || key == VK_DOWN) {
        if (app.focus == 0) {
            if (!app.entries.empty()) {
                if (key == VK_UP) {
                    app.selected = app.selected == 0 ? app.entries.size() - 1
                                                     : app.selected - 1;
                } else {
                    app.selected = (app.selected + 1) % app.entries.size();
                }
                RECT client{};
                GetClientRect(window, &client);
                keepSelectionVisible(app, client.bottom);
            }
        } else {
            app.focus = key == VK_UP ? (app.focus == 1 ? 5 : app.focus - 1)
                                     : (app.focus == 5 ? 1 : app.focus + 1);
        }
    } else if (key == VK_LEFT || key == VK_RIGHT) {
        app.focus = key == VK_LEFT ? (app.focus + 5) % 6 : (app.focus + 1) % 6;
    } else if (key == VK_RETURN || key == VK_SPACE) {
        if (app.focus == 1) startForm(app, false);
        else if (app.focus == 5) {
            app.originalTheme = app.theme;
            app.settingsFocus = 0;
            app.setScreen(Screen::Settings);
        }
        else if (!app.entries.empty()) {
            if (app.focus == 2) beginUnlock(app, EntryAction::View);
            else if (app.focus == 3) beginUnlock(app, EntryAction::Edit);
            else if (app.focus == 4) beginUnlock(app, EntryAction::Delete);
            else if (app.focus == 0) beginUnlock(app, EntryAction::View);
        } else if (app.focus >= 2 && app.focus <= 4) {
            app.status = "Add an entry before selecting this action.";
        }
    } else if (key == VK_ESCAPE) {
        PostMessageA(window, WM_CLOSE, 0, 0);
    }
}

void handleFormKey(App& app, WPARAM key) {
    if (key == VK_ESCAPE) {
        closeDialog(app);
    } else if (key == VK_TAB || key == VK_DOWN || key == VK_RIGHT) {
        app.form.focus = (app.form.focus + 1) % 8;
    } else if (key == VK_UP || key == VK_LEFT) {
        app.form.focus = (app.form.focus + 7) % 8;
    } else if (key == VK_BACK) {
        std::string* value = nullptr;
        if (app.form.focus == 0) value = &app.form.site;
        else if (app.form.focus == 1) value = &app.form.username;
        else if (app.form.focus == 2) value = &app.form.password;
        else if (app.form.focus == 4) value = &app.form.length;
        else if (app.form.focus == 5) value = &app.form.master;
        if (value && !value->empty()) {
            SecureZeroMemory(value->data() + value->size() - 1, 1);
            value->pop_back();
            if (app.form.focus == 4 && app.form.generate) {
                updateGeneratedPassword(app);
            }
        }
    } else if (key == VK_SPACE && app.form.focus == 3) {
        app.form.generate = !app.form.generate;
        if (app.form.generate) updateGeneratedPassword(app);
    } else if (key == VK_RETURN) {
        if (app.form.focus == 6) closeDialog(app);
        else if (app.form.focus == 7) saveForm(app);
        else if (app.form.focus == 3) {
            handleFormKey(app, VK_SPACE);
        } else {
            app.form.focus = (app.form.focus + 1) % 8;
        }
    }
}

void handleFormChar(App& app, wchar_t character) {
    if (character < 32 || character > 126) return;
    std::string* value = nullptr;
    std::size_t limit = 256;
    if (app.form.focus == 0) value = &app.form.site;
    else if (app.form.focus == 1) value = &app.form.username;
    else if (app.form.focus == 2) {
        value = &app.form.password;
        limit = 1024;
    } else if (app.form.focus == 4) {
        value = &app.form.length;
        limit = 3;
        if (character < '0' || character > '9') return;
    } else if (app.form.focus == 5) {
        value = &app.form.master;
        limit = 1024;
    }
    if (value && value->size() < limit) {
        value->push_back(static_cast<char>(character));
        if (app.form.focus == 4 && app.form.generate) {
            updateGeneratedPassword(app);
        }
    }
}

void setGlowIntensityFromX(App& app, int x) {
    const int minimum = app.intensitySlider.left + 8;
    const int maximum = app.intensitySlider.right - 8;
    if (maximum <= minimum) return;
    const double ratio = std::clamp(
        static_cast<double>(x - minimum) / (maximum - minimum), 0.0, 1.0);
    app.theme.intensity = static_cast<int>(std::lround(ratio * 100.0));
}

void endIntensityDrag(App& app, HWND window) {
    if (!app.draggingIntensity) return;
    app.draggingIntensity = false;
    if (GetCapture() == window) ReleaseCapture();
}

void activateSettings(App& app, int x, int y) {
    for (std::size_t i = 0; i < std::size(app.paletteRects); ++i) {
        if (contains(app.paletteRects[i], x, y)) {
            app.settingsFocus = static_cast<int>(i);
            app.theme.palette = i;
            return;
        }
    }
    if (contains(app.glowMinus, x, y)) {
        app.settingsFocus = 5;
        app.theme.glow = std::max(0, app.theme.glow - 1);
    } else if (contains(app.glowPlus, x, y)) {
        app.settingsFocus = 6;
        app.theme.glow = std::min(4, app.theme.glow + 1);
    } else if (contains(app.intensitySlider, x, y)) {
        app.settingsFocus = 7;
        setGlowIntensityFromX(app, x);
    } else if (contains(app.dialogButtons[0], x, y)) {
        app.settingsFocus = 8;
        try {
            saveGuiTheme(app.theme);
            app.error.clear();
            app.status = "Appearance saved to gui-theme.cfg.";
            app.setScreen(Screen::Main);
        } catch (const std::exception& error) {
            app.error = error.what();
        }
    }
}

void handleClick(App& app, HWND window, int x, int y) {
    if (app.screen == Screen::Main) {
        for (std::size_t i = 0; i < app.rowCount; ++i) {
            if (contains(app.listRows[i], x, y)) {
                app.selected = app.firstVisible + i;
                app.focus = 0;
                beginUnlock(app, EntryAction::View);
                return;
            }
        }
        if (contains(app.sidebar, x, y) && y >= app.sidebar.bottom - 90) {
            app.focus = 1;
            startForm(app, false);
        } else if (contains(app.mainButtons[0], x, y)) {
            app.focus = 2;
            if (!app.entries.empty()) beginUnlock(app, EntryAction::View);
        } else if (contains(app.mainButtons[1], x, y)) {
            app.focus = 3;
            if (!app.entries.empty()) beginUnlock(app, EntryAction::Edit);
        } else if (contains(app.mainButtons[2], x, y)) {
            app.focus = 4;
            if (!app.entries.empty()) beginUnlock(app, EntryAction::Delete);
        } else if (x > app.sidebar.right - 170 && y < 82) {
            app.focus = 5;
            app.originalTheme = app.theme;
            app.settingsFocus = 0;
            app.setScreen(Screen::Settings);
        } else if (x < app.sidebar.right && y > 120) {
            app.focus = 0;
        }
    } else if (app.screen == Screen::Form) {
        if (contains(app.formFields[6], x, y)) {
            app.form.focus = 6;
            closeDialog(app);
        } else if (contains(app.formFields[7], x, y)) {
            app.form.focus = 7;
            saveForm(app);
        }
        else {
            for (int i = 0; i < 6; ++i) {
                if (contains(app.formFields[i], x, y)) {
                    app.form.focus = i;
                    if (i == 3) handleFormKey(app, VK_SPACE);
                    break;
                }
            }
        }
    } else if (app.screen == Screen::Unlock) {
        if (contains(app.dialogButtons[0], x, y)) {
            app.dialogFocus = 1;
            submitUnlock(app);
        } else if (contains(app.dialogButtons[1], x, y)) {
            app.dialogFocus = 2;
            closeDialog(app);
        } else if (contains(app.formFields[0], x, y)) {
            app.dialogFocus = 0;
        }
    } else if (app.screen == Screen::Reveal) {
        if (contains(app.dialogButtons[0], x, y)) {
            app.dialogFocus = 0;
            handleCopyPassword(window, app);
        } else if (contains(app.dialogButtons[1], x, y)) {
            closeDialog(app);
        }
    } else if (app.screen == Screen::ConfirmDelete) {
        if (contains(app.dialogButtons[0], x, y)) {
            app.dialogFocus = 0;
            deleteEntry(app);
        } else if (contains(app.dialogButtons[1], x, y)) {
            app.dialogFocus = 1;
            closeDialog(app);
        }
    } else {
        activateSettings(app, x, y);
        if (app.screen != Screen::Settings) endIntensityDrag(app, window);
        else if (contains(app.intensitySlider, x, y)) {
            app.draggingIntensity = true;
            SetCapture(window);
        }
    }
}

LRESULT CALLBACK windowProcedure(HWND window, UINT message, WPARAM wParam,
                                 LPARAM lParam) {
    App* app = reinterpret_cast<App*>(GetWindowLongPtrA(window, GWLP_USERDATA));
    if (message == WM_NCCREATE) {
        const auto* create = reinterpret_cast<CREATESTRUCTA*>(lParam);
        app = static_cast<App*>(create->lpCreateParams);
        SetWindowLongPtrA(window, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(app));
    }
    if (!app) return DefWindowProcA(window, message, wParam, lParam);

    switch (message) {
        case WM_CREATE:
            SetTimer(window, 1, 16, nullptr);
            return 0;
        case WM_ERASEBKGND:
            return 1;
        case WM_TIMER:
            for (std::size_t i = 0; i < app->hoverAmounts.size(); ++i) {
                const double target = app->hoverTargets[i] ? 1.0 : 0.0;
                app->hoverAmounts[i] += (target - app->hoverAmounts[i]) * 0.2;
                if (std::abs(target - app->hoverAmounts[i]) < 0.01) {
                    app->hoverAmounts[i] = target;
                }
            }
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_PAINT: {
            PAINTSTRUCT ps{};
            HDC dc = BeginPaint(window, &ps);
            RECT client{};
            GetClientRect(window, &client);
            const int width = client.right;
            const int height = client.bottom;
            app->nextHoverTarget = 0;
            app->hoverTargets.fill(false);
            HDC buffer = CreateCompatibleDC(dc);
            HBITMAP bitmap = CreateCompatibleBitmap(dc, width, height);
            HGDIOBJ oldBitmap = SelectObject(buffer, bitmap);
            paint(buffer, *app, width, height);
            BitBlt(dc, 0, 0, width, height, buffer, 0, 0, SRCCOPY);
            SelectObject(buffer, oldBitmap);
            DeleteObject(bitmap);
            DeleteDC(buffer);
            EndPaint(window, &ps);
            return 0;
        }
        case WM_KEYDOWN:
            if (app->screen == Screen::Main) {
                handleMainKey(*app, window, wParam);
            } else if (app->screen == Screen::Form) {
                handleFormKey(*app, wParam);
            } else if (app->screen == Screen::Unlock) {
                if (wParam == VK_ESCAPE) closeDialog(*app);
                else if (wParam == VK_TAB || wParam == VK_DOWN || wParam == VK_RIGHT) {
                    app->dialogFocus = (app->dialogFocus + 1) % 3;
                } else if (wParam == VK_UP || wParam == VK_LEFT) {
                    app->dialogFocus = (app->dialogFocus + 2) % 3;
                }
                else if (wParam == VK_BACK && app->dialogFocus == 0 &&
                         !app->master.empty()) {
                    SecureZeroMemory(app->master.data() + app->master.size() - 1, 1);
                    app->master.pop_back();
                } else if (wParam == VK_RETURN) {
                    if (app->dialogFocus == 2) closeDialog(*app);
                    else submitUnlock(*app);
                }
            } else if (app->screen == Screen::ConfirmDelete) {
                if (wParam == 'Y') deleteEntry(*app);
                else if (wParam == 'N' || wParam == VK_ESCAPE) closeDialog(*app);
                else if (wParam == VK_TAB || wParam == VK_RIGHT || wParam == VK_DOWN) {
                    app->dialogFocus = (app->dialogFocus + 1) % 2;
                } else if (wParam == VK_LEFT || wParam == VK_UP) {
                    app->dialogFocus = (app->dialogFocus + 1) % 2;
                } else if (wParam == VK_RETURN) {
                    if (app->dialogFocus == 0) deleteEntry(*app);
                    else closeDialog(*app);
                }
            } else if (app->screen == Screen::Reveal) {
                if (wParam == VK_ESCAPE) {
                    closeDialog(*app);
                } else if (wParam == VK_TAB || wParam == VK_RIGHT ||
                           wParam == VK_DOWN || wParam == VK_LEFT ||
                           wParam == VK_UP) {
                    app->dialogFocus = 1 - app->dialogFocus;
                } else if (wParam == VK_RETURN || wParam == VK_SPACE) {
                    if (app->dialogFocus == 0) handleCopyPassword(window, *app);
                    else closeDialog(*app);
                }
            } else if (app->screen == Screen::Settings) {
                if (wParam == VK_ESCAPE) {
                    app->theme = app->originalTheme;
                    app->setScreen(Screen::Main);
                    endIntensityDrag(*app, window);
                } else if (wParam == VK_RETURN) {
                    if (app->settingsFocus < static_cast<int>(std::size(kPalettes))) {
                        app->theme.palette =
                            static_cast<std::size_t>(app->settingsFocus);
                    } else if (app->settingsFocus == 5) {
                        app->theme.glow = std::max(0, app->theme.glow - 1);
                    } else if (app->settingsFocus == 6) {
                        app->theme.glow = std::min(4, app->theme.glow + 1);
                    } else if (app->settingsFocus == 8) {
                        try {
                            saveGuiTheme(app->theme);
                            app->status = "Appearance saved to gui-theme.cfg.";
                            app->error.clear();
                            app->setScreen(Screen::Main);
                            endIntensityDrag(*app, window);
                        } catch (const std::exception& error) {
                            app->error = error.what();
                        }
                    }
                } else if (wParam == VK_TAB) {
                    app->settingsFocus = (app->settingsFocus + 1) % 9;
                } else if (wParam == VK_RIGHT || wParam == VK_UP ||
                           wParam == VK_LEFT || wParam == VK_DOWN) {
                    if (app->settingsFocus == 7) {
                        const bool increase =
                            wParam == VK_RIGHT || wParam == VK_UP;
                        app->theme.intensity = std::clamp(
                            app->theme.intensity + (increase ? 5 : -5), 0, 100);
                    } else {
                        const bool advance =
                            wParam == VK_RIGHT || wParam == VK_DOWN;
                        app->settingsFocus =
                            (app->settingsFocus + (advance ? 1 : 8)) % 9;
                    }
                } else if (wParam == VK_SUBTRACT || wParam == VK_OEM_MINUS) {
                    app->theme.glow = std::max(0, app->theme.glow - 1);
                } else if (wParam == VK_ADD || wParam == VK_OEM_PLUS) {
                    app->theme.glow = std::min(4, app->theme.glow + 1);
                }
            } else if (wParam == VK_ESCAPE || wParam == VK_RETURN ||
                       wParam == VK_SPACE) {
                closeDialog(*app);
            }
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_CHAR:
            if (app->screen == Screen::Form) {
                handleFormChar(*app, static_cast<wchar_t>(wParam));
            } else if (app->screen == Screen::Unlock && app->dialogFocus == 0 &&
                       wParam >= 32 &&
                       wParam <= 126 && app->master.size() < 1024) {
                app->master.push_back(static_cast<char>(wParam));
            }
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_LBUTTONDOWN:
            handleClick(*app, window, GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam));
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_LBUTTONUP:
            endIntensityDrag(*app, window);
            return 0;
        case WM_MOUSEMOVE:
            app->mousePosition = {GET_X_LPARAM(lParam), GET_Y_LPARAM(lParam)};
            app->mouseInside = true;
            if (app->draggingIntensity && app->screen == Screen::Settings) {
                setGlowIntensityFromX(*app, app->mousePosition.x);
            }
            if (!app->trackingMouse) {
                TRACKMOUSEEVENT tracking{};
                tracking.cbSize = sizeof(tracking);
                tracking.dwFlags = TME_LEAVE;
                tracking.hwndTrack = window;
                app->trackingMouse = TrackMouseEvent(&tracking) != FALSE;
            }
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_MOUSELEAVE:
            app->mouseInside = false;
            app->trackingMouse = false;
            app->mousePosition = {-1, -1};
            InvalidateRect(window, nullptr, FALSE);
            return 0;
        case WM_CAPTURECHANGED:
            app->draggingIntensity = false;
            return 0;
        case WM_MOUSEWHEEL:
            if (app->screen == Screen::Main && !app->entries.empty()) {
                const int delta = GET_WHEEL_DELTA_WPARAM(wParam);
                if (delta > 0) app->selected = app->selected == 0
                                                  ? app->entries.size() - 1
                                                  : app->selected - 1;
                else app->selected = (app->selected + 1) % app->entries.size();
                RECT client{};
                GetClientRect(window, &client);
                keepSelectionVisible(*app, client.bottom);
                InvalidateRect(window, nullptr, FALSE);
            }
            return 0;
        case WM_GETMINMAXINFO: {
            auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
            info->ptMinTrackSize.x = 820;
            info->ptMinTrackSize.y = 660;
            return 0;
        }
        case WM_CLOSE:
            DestroyWindow(window);
            return 0;
        case WM_DESTROY:
            KillTimer(window, 1);
            PostQuitMessage(0);
            return 0;
    }
    return DefWindowProcA(window, message, wParam, lParam);
}

} // namespace

int WINAPI WinMain(HINSTANCE instance, HINSTANCE, LPSTR, int showCommand) {
    SetProcessDPIAware();
    try {
        App app;
        app.entries = loadVault();
        if (!app.entries.empty()) {
            app.status = std::to_string(app.entries.size()) + " saved entries";
        }
        WNDCLASSA windowClass{};
        windowClass.lpfnWndProc = windowProcedure;
        windowClass.hInstance = instance;
        windowClass.hCursor = LoadCursorA(nullptr, IDC_ARROW);
        windowClass.hIcon = LoadIconA(nullptr, IDI_APPLICATION);
        windowClass.hbrBackground = CreateSolidBrush(kBackground);
        windowClass.lpszClassName = "NightVaultWindow";
        if (!RegisterClassA(&windowClass)) {
            throw std::runtime_error("Could not register the application window");
        }
        HWND window = CreateWindowExA(
            0, windowClass.lpszClassName, "Night Vault - Password Manager",
            WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, 1120, 760,
            nullptr, nullptr, instance, &app);
        if (!window) throw std::runtime_error("Could not create the application window");
        ShowWindow(window, showCommand);
        UpdateWindow(window);

        MSG message{};
        while (GetMessageA(&message, nullptr, 0, 0) > 0) {
            TranslateMessage(&message);
            DispatchMessageA(&message);
        }
        DeleteObject(windowClass.hbrBackground);
        return static_cast<int>(message.wParam);
    } catch (const std::exception& error) {
        MessageBoxA(nullptr, error.what(), "Password Manager", MB_OK | MB_ICONERROR);
        return 1;
    }
}
