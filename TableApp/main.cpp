/**
 * @file TableApp/main.cpp
 * @brief Основная программа с интерфейсом табличного шифра.
 * @details Запрашивает положительное число столбцов, показывает меню
 * шифрования и расшифрования и выводит результат или сообщение об ошибке.
 * @author Королев Д.А.
 * @version 1.0
 * @date 2026
 */

#include <iostream>
#include <limits>
#include <string>

#include "modTableCipher.h"

/**
 * @brief Запускает консольный интерфейс табличного шифра.
 * @return 0 при штатном завершении, 1 при ошибке ввода ключа.
 */
int main()
{
    std::string keyLine;

    std::cout
        << "Маршрутная перестановка. "
        << "Введите положительное число столбцов: ";

    if (!std::getline(std::cin, keyLine)) {
        return 0;
    }

    try {
        std::size_t parsed = 0;
        const int keyValue = std::stoi(keyLine, &parsed);

        if (parsed != keyLine.size()) {
            throw cipher_error("Ключ должен быть целым числом");
        }

        if (keyValue <= 0) {
            throw cipher_error(
                "Число столбцов должно быть положительным");
        }

        modTableCipher cipher(keyValue);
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
        std::cerr << "Ошибка ключа: "
                  << error.what() << '\n';
        return 1;
    } catch (const std::exception& error) {
        std::cerr << "Ошибка ввода ключа: "
                  << error.what() << '\n';
        return 1;
    }

    return 0;
}