/**
 * @file GronsfeldApp/modAlphaCipher.h
 * @brief Объявление класса шифрования методом Гронсфельда.
 */

#pragma once

#include <map>
#include <stdexcept>
#include <string>
#include <vector>

/**
 * @brief Исключение для ошибок при работе с шифратором.
 * @details Используется для сообщений об ошибках ключа и текста.
 */
class cipher_error : public std::invalid_argument {
public:
    /**
     * @brief Создаёт исключение с описанием ошибки.
     * @param[in] message Текст сообщения об ошибке.
     */
    explicit cipher_error(const std::string& message)
        : std::invalid_argument(message) {}
};

/**
 * @brief Шифратор и дешифратор методом Гронсфельда.
 * @details Хранит алфавит, таблицы преобразования символов и ключ.
 * Проверка и преобразование ключа и текста выполняются вспомогательными
 * методами класса.
 */
class modAlphaCipher {
private:
    /** Алфавит, используемый для преобразования символов. */
    std::vector<std::string> numAlpha;

    /** Соответствие символов алфавита их числовым индексам. */
    std::map<std::string, int> alphaNum;

    /** Соответствие строчных символов их прописным вариантам. */
    std::map<std::string, std::string> lowerToUpper;

    /** Ключ в числовом представлении. */
    std::vector<int> key;

    /**
     * @brief Разбивает строку UTF-8 на отдельные символы.
     * @param[in] text Строка в кодировке UTF-8.
     * @return Вектор символов, представленных строками.
     */
    static std::vector<std::string> splitUtf8(const std::string& text);

    /**
     * @brief Преобразует текст в числовые индексы символов.
     * @param[in] text Исходная строка.
     * @return Вектор числовых индексов.
     */
    std::vector<int> convert(const std::string& text) const;

    /**
     * @brief Преобразует числовые индексы в строку.
     * @param[in] values Вектор числовых индексов.
     * @return Строка, составленная из соответствующих символов.
     */
    std::string convert(const std::vector<int>& values) const;

    /**
     * @brief Проверяет и подготавливает ключ.
     * @param[in] text Строка ключа.
     * @return Подготовленный ключ.
     */
    std::string getValidKey(const std::string& text) const;

    /**
     * @brief Проверяет и подготавливает открытый текст.
     * @param[in] text Исходный открытый текст.
     * @return Подготовленный открытый текст.
     */
    std::string getValidOpenText(const std::string& text) const;

    /**
     * @brief Проверяет и подготавливает зашифрованный текст.
     * @param[in] text Исходный шифротекст.
     * @return Подготовленный шифротекст.
     */
    std::string getValidCipherText(const std::string& text) const;

public:
    /** Конструктор без ключа запрещён. */
    modAlphaCipher() = delete;

    /**
     * @brief Создаёт шифратор с заданным ключом.
     * @param[in] skey Ключ шифрования.
     * @throw cipher_error Если ключ некорректен.
     */
    explicit modAlphaCipher(const std::string& skey);

    /**
     * @brief Шифрует открытый текст.
     * @param[in] open_text Текст для шифрования.
     * @return Зашифрованный текст.
     * @throw cipher_error Если текст содержит недопустимые данные.
     */
    std::string encrypt(const std::string& open_text) const;

    /**
     * @brief Расшифровывает шифротекст.
     * @param[in] cipher_text Текст для расшифрования.
     * @return Расшифрованный текст.
     * @throw cipher_error Если текст содержит недопустимые данные.
     */
    std::string decrypt(const std::string& cipher_text) const;
};