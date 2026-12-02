/**
 * @file GronsfeldApp/main.cpp
 * @brief Основная программа с консольным интерфейсом шифра Гронсфельда.
 * @details Запрашивает ключ, предлагает выбрать шифрование или
 * расшифрование и выводит результат либо сообщение об ошибке.
 * @author Королев Д.А.
 * @version 1.0
 * @date 2026
 */

/**
 * @mainpage Документация модулей шифрования
 *
 * Документация описывает две консольные программы и соответствующие
 * модули шифрования.
 *
 * @section gronsfeld Шифр Гронсфельда
 * Программа запрашивает ключ и позволяет зашифровать или расшифровать
 * текст методом Гронсфельда.
 *
 * @section table Табличная маршрутная перестановка
 * Программа запрашивает положительное число столбцов и выполняет
 * шифрование или расшифрование методом табличной перестановки.
 *
 * @section contents Состав документации
 * Описаны пользовательские интерфейсы программ, классы шифрования,
 * их методы и исходные файлы. Тестовые программы в документацию
 * не включены.
 */

#include <iostream>
#include <limits>
#include <string>

#include "modAlphaCipher.h"

/**
 * @brief Запускает консольный интерфейс программы.
 * @return 0 при штатном завершении, 1 если не удалось создать шифратор.
 */

int main()
{
    std::string key;

    std::cout << "Шифр Гронсфельда. Введите ключ: ";
    if (!std::getline(std::cin, key)) {
        return 0;
    }

    try {
        modAlphaCipher cipher(key);
        std::cout << "Ключ принят.\n";

        while (true) {
            std::cout
                << "\nОперация "
                << "(0 — выход, 1 — зашифровать, 2 — расшифровать): ";

            int operation = -1;

            if (!(std::cin >> operation)) {
                if (std::cin.eof()) {
                    break;
                }

                std::cin.clear();
                std::cin.ignore(
                    std::numeric_limits<std::streamsize>::max(), '\n');

                std::cout << "Ошибка: введите номер операции.\n";
                continue;
            }

            std::cin.ignore(
                std::numeric_limits<std::streamsize>::max(), '\n');

            if (operation == 0) {
                break;
            }

            if (operation != 1 && operation != 2) {
                std::cout << "Ошибка: недопустимая операция.\n";
                continue;
            }

            std::string text;
            std::cout << "Введите текст: ";

            if (!std::getline(std::cin, text)) {
                break;
            }

            try {
                if (operation == 1) {
                    const std::string result = cipher.encrypt(text);
                    std::cout << "Зашифрованный текст: "
                              << result << '\n';
                } else {
                    const std::string result = cipher.decrypt(text);
                    std::cout << "Расшифрованный текст: "
                              << result << '\n';
                }
            } catch (const cipher_error& error) {
                std::cerr << "Ошибка обработки текста: "
                          << error.what() << '\n';
            }
        }
    } catch (const cipher_error& error) {
        std::cerr << "Ошибка при создании шифратора: "
                  << error.what() << '\n';
        return 1;
    }

    return 0;
}