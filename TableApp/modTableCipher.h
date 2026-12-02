/**
 * @file TableApp/modTableCipher.h
 * @brief Объявление класса табличного шифра маршрутной перестановки.
 */

#pragma once

#include <cstddef>
#include <stdexcept>
#include <string>
#include <vector>

class cipher_error : public std::invalid_argument {
public:
    /** @brief Создаёт исключение с сообщением об ошибке. */
    explicit cipher_error(const std::string& message)
        : std::invalid_argument(message) {}
};

/**
 * @brief Шифратор и дешифратор методом табличной маршрутной перестановки.
 * @details Текст обрабатывается с использованием таблицы, число столбцов
 * которой задаётся положительным ключом.
 */
class modTableCipher {
private:
    /** Число столбцов таблицы, заданное ключом. */
    std::size_t cols;

    /**
     * @brief Разбивает UTF-8-строку на отдельные символы.
     * @param[in] text Строка, которую требуется разделить.
     * @return Вектор UTF-8-представлений отдельных символов.
     * @throw cipher_error Если последовательность UTF-8 некорректна или оборвана.
     */
    static std::vector<std::string> splitUtf8(
        const std::string& text);

    /**
     * @brief Проверяет и подготавливает открытый текст.
     * @param[in] text Исходный открытый текст.
     * @return Текст из прописных русских букв.
     * @throw cipher_error Если после удаления прочих символов текст пуст.
     * @details Строчные русские буквы преобразуются в прописные,
     * символы вне русского алфавита удаляются.
     */
    std::string getValidOpenText(
        const std::string& text) const;

    /**
     * @brief Проверяет зашифрованный текст.
     * @param[in] text Исходный шифротекст.
     * @return Проверенный шифротекст без изменений.
     * @throw cipher_error Если строка пуста или содержит не прописные
     * русские буквы.
     */
    std::string getValidCipherText(
        const std::string& text) const;

public:
    /** Конструктор без ключа запрещён. */
    modTableCipher() = delete;

    /**
     * @brief Создаёт шифратор с заданным числом столбцов.
     * @param[in] key Положительное число столбцов таблицы.
     * @throw cipher_error Если ключ меньше или равен нулю.
     */
    explicit modTableCipher(int key);

    /**
     * @brief Шифрует открытый текст маршрутной перестановкой.
     * @param[in] open_text Открытый текст.
     * @return Зашифрованный текст.
     * @throw cipher_error Если текст пуст после проверки
     * или содержит некорректную UTF-8-последовательность.
     */
    std::string encrypt(const std::string& open_text) const;

    /**
     * @brief Расшифровывает текст, зашифрованный маршрутной перестановкой.
     * @param[in] cipher_text Зашифрованный текст.
     * @return Исходный текст из прописных русских букв.
     * @throw cipher_error Если текст пуст, содержит недопустимые символы
     * или имеет некорректную длину.
     */
    std::string decrypt(const std::string& cipher_text) const;
};