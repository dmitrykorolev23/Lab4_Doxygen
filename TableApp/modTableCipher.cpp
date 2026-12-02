/**
 * @file TableApp/modTableCipher.cpp
 * @brief Реализация табличного шифра маршрутной перестановки.
 * @details Содержит проверку UTF-8 и текста, а также алгоритмы
 * шифрования и расшифрования с использованием таблицы.
 */

#include "modTableCipher.h"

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

std::vector<std::string> modTableCipher::splitUtf8(
    const std::string& text)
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

modTableCipher::modTableCipher(int key)
    : cols(0)
{
    if (key <= 0) {
        throw cipher_error(
            "Число столбцов должно быть положительным");
    }

    cols = static_cast<std::size_t>(key);
}

std::string modTableCipher::getValidOpenText(
    const std::string& text) const
{
    std::string result;

    for (const auto& symbol : splitUtf8(text)) {
        for (std::size_t i = 0; i < russianUpper.size(); ++i) {
            if (symbol == russianUpper[i]) {
                result += russianUpper[i];
                break;
            }

            if (symbol == russianLower[i]) {
                result += russianUpper[i];
                break;
            }
        }

        // Символы вне русского алфавита удаляются.
    }

    if (result.empty()) {
        throw cipher_error(
            "Открытый текст пуст после удаления недопустимых символов");
    }

    return result;
}

std::string modTableCipher::getValidCipherText(
    const std::string& text) const
{
    if (text.empty()) {
        throw cipher_error("Пустой шифротекст недопустим");
    }

    for (const auto& symbol : splitUtf8(text)) {
        bool found = false;

        for (const auto& upper : russianUpper) {
            if (symbol == upper) {
                found = true;
                break;
            }
        }

        if (!found) {
            throw cipher_error(
                "Шифротекст должен содержать только прописные русские буквы");
        }
    }

    return text;
}

std::string modTableCipher::encrypt(
    const std::string& open_text) const
{
    const std::vector<std::string> letters =
        splitUtf8(getValidOpenText(open_text));

    const std::size_t length = letters.size();
    const std::size_t rows = (length + cols - 1) / cols;

    std::string result;
    result.reserve(open_text.size());

    for (std::size_t col = cols; col-- > 0;) {
        for (std::size_t row = 0; row < rows; ++row) {
            const std::size_t index = row * cols + col;

            if (index < length) {
                result += letters[index];
            }
        }
    }

    return result;
}

std::string modTableCipher::decrypt(
    const std::string& cipher_text) const
{
    const std::vector<std::string> letters =
        splitUtf8(getValidCipherText(cipher_text));

    const std::size_t length = letters.size();
    const std::size_t rows = (length + cols - 1) / cols;

    std::vector<std::string> original(length);
    std::size_t k = 0;

    for (std::size_t col = cols; col-- > 0;) {
        for (std::size_t row = 0; row < rows; ++row) {
            const std::size_t index = row * cols + col;

            if (index < length) {
                if (k >= letters.size()) {
                    throw cipher_error(
                        "Некорректная длина шифротекста");
                }

                original[index] = letters[k++];
            }
        }
    }

    if (k != length) {
        throw cipher_error("Некорректная длина шифротекста");
    }

    std::string result;
    for (const auto& symbol : original) {
        result += symbol;
    }

    return result;
}