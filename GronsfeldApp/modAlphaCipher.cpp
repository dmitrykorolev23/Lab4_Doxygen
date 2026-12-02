/**
 * @file GronsfeldApp/modAlphaCipher.cpp
 * @brief Реализация шифра Гронсфельда.
 * @details Содержит проверку и нормализацию входных данных, разбиение UTF-8
 * на символы и реализацию шифрования и расшифрования.
 */

#include "modAlphaCipher.h"

#include <cstddef>

namespace {
const std::vector<std::string> russianUpper = {
    "А", "Б", "В", "Г", "Д", "Е", "Ё", "Ж", "З", "И", "Й",
    "К", "Л", "М", "Н", "О", "П", "Р", "С", "Т", "У", "Ф",
    "Х", "Ц", "Ч", "Ш", "Щ", "Ъ", "Ы", "Ь", "Э", "Ю", "Я"
};

const std::vector<std::string> russianLower = {
    "а", "б", "в", "г", "д", "е", "ё", "ж", "з", "и", "й",
    "к", "л", "м", "н", "о", "п", "р", "с", "т", "у", "ф",
    "х", "ц", "ч", "ш", "щ", "ъ", "ы", "ь", "э", "ю", "я"
};
}

// Разбивает корректную UTF-8-строку на символы.
// Некорректная последовательность байтов считается ошибкой.
std::vector<std::string> modAlphaCipher::splitUtf8(const std::string& text)
{
    std::vector<std::string> result;

    for (std::size_t i = 0; i < text.size();) {
        const unsigned char first =
            static_cast<unsigned char>(text[i]);

        std::size_t length = 0;

        if (first <= 0x7F) {
            length = 1;
        } else if (first >= 0xC2 && first <= 0xDF) {
            length = 2;
        } else if (first >= 0xE0 && first <= 0xEF) {
            length = 3;
        } else if (first >= 0xF0 && first <= 0xF4) {
            length = 4;
        } else {
            throw cipher_error("Некорректная последовательность UTF-8");
        }

        if (i + length > text.size()) {
            throw cipher_error("Оборванная последовательность UTF-8");
        }

        for (std::size_t j = 1; j < length; ++j) {
            const unsigned char next =
                static_cast<unsigned char>(text[i + j]);

            if ((next & 0xC0) != 0x80) {
                throw cipher_error("Некорректная последовательность UTF-8");
            }
        }

        const unsigned char second =
            length > 1
                ? static_cast<unsigned char>(text[i + 1])
                : 0;

        if ((first == 0xE0 && second < 0xA0) ||
            (first == 0xED && second >= 0xA0) ||
            (first == 0xF0 && second < 0x90) ||
            (first == 0xF4 && second > 0x8F)) {
            throw cipher_error("Некорректная последовательность UTF-8");
        }

        result.push_back(text.substr(i, length));
        i += length;
    }

    return result;
}

modAlphaCipher::modAlphaCipher(const std::string& skey)
    : numAlpha(russianUpper)
{
    for (std::size_t i = 0; i < numAlpha.size(); ++i) {
        alphaNum[numAlpha[i]] = static_cast<int>(i);
        lowerToUpper[russianLower[i]] = numAlpha[i];
    }

    key = convert(getValidKey(skey));
}

std::string modAlphaCipher::getValidKey(const std::string& text) const
{
    if (text.empty()) {
        throw cipher_error("Пустой ключ недопустим");
    }

    std::string result;

    for (const auto& symbol : splitUtf8(text)) {
        const auto lower = lowerToUpper.find(symbol);
        const std::string upper =
            (lower == lowerToUpper.end()) ? symbol : lower->second;

        if (alphaNum.find(upper) == alphaNum.end()) {
            throw cipher_error(
                "Ключ содержит символ, не входящий в русский алфавит");
        }

        result += upper;
    }

    return result;
}

std::string modAlphaCipher::getValidOpenText(
    const std::string& text) const
{
    std::string result;

    for (const auto& symbol : splitUtf8(text)) {
        const auto lower = lowerToUpper.find(symbol);

        if (lower != lowerToUpper.end()) {
            result += lower->second;
        } else if (alphaNum.find(symbol) != alphaNum.end()) {
            result += symbol;
        }

        // Пробелы, цифры, знаки и прочие символы пропускаются.
    }

    if (result.empty()) {
        throw cipher_error(
            "Открытый текст пуст после удаления недопустимых символов");
    }

    return result;
}

std::string modAlphaCipher::getValidCipherText(
    const std::string& text) const
{
    if (text.empty()) {
        throw cipher_error("Пустой шифротекст недопустим");
    }

    for (const auto& symbol : splitUtf8(text)) {
        if (alphaNum.find(symbol) == alphaNum.end()) {
            throw cipher_error(
                "Шифротекст должен содержать только прописные русские буквы");
        }
    }

    return text;
}

std::vector<int> modAlphaCipher::convert(
    const std::string& text) const
{
    std::vector<int> result;

    for (const auto& symbol : splitUtf8(text)) {
        const auto it = alphaNum.find(symbol);

        if (it == alphaNum.end()) {
            throw cipher_error(
                "Внутренняя ошибка преобразования символа");
        }

        result.push_back(it->second);
    }

    return result;
}

std::string modAlphaCipher::convert(
    const std::vector<int>& values) const
{
    std::string result;

    for (int value : values) {
        if (value < 0 ||
            static_cast<std::size_t>(value) >= numAlpha.size()) {
            throw cipher_error(
                "Внутренняя ошибка: индекс вне алфавита");
        }

        result += numAlpha[static_cast<std::size_t>(value)];
    }

    return result;
}

std::string modAlphaCipher::encrypt(
    const std::string& open_text) const
{
    const std::vector<int> original =
        convert(getValidOpenText(open_text));

    std::vector<int> work = original;
    const int alphabetSize = static_cast<int>(numAlpha.size());

    for (std::size_t i = 0; i < work.size(); ++i) {
        work[i] =
            (work[i] + key[i % key.size()]) % alphabetSize;
    }

    return convert(work);
}

std::string modAlphaCipher::decrypt(
    const std::string& cipher_text) const
{
    const std::vector<int> original =
        convert(getValidCipherText(cipher_text));

    std::vector<int> work = original;
    const int alphabetSize = static_cast<int>(numAlpha.size());

    for (std::size_t i = 0; i < work.size(); ++i) {
        work[i] =
            (work[i] + alphabetSize -
             key[i % key.size()]) % alphabetSize;
    }

    return convert(work);
}