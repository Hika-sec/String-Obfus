# obfus.h — Документация на русском

Лёгкая header-only библиотека для обфускации строк на этапе компиляции с расшифровкой при использовании. Использует RC4 для шифрования. Поддерживает хеширование строк, фрагментацию (string stacking) и стекирование строк.

**Нет зависимостей от STL контейнеров** — только `<cstddef>`, `<cstdint>`, `<array>`, `<utility>`.

---

## Особенности

- **Compile-time шифрование RC4** — строки шифруются во время компиляции (constexpr KSA + PRGA)
- **Runtime расшифровка** — расшифровка происходит только при первом обращении
- **Ключи хранятся в структуре** — 16-байтовый ключ RC4 сохраняется вместе с данными
- **Фрагментация строк** — разбиение строки на N частей (string stacking)
- **Стекирование** — объединение нескольких строк в один обфусцированный блоб (fixed capacity)
- **Seed поддержка** — дополнительная энтропия через seed
- **Thread-local буферы** — безопасность в многопоточных приложениях
- **Нет std::vector / std::string** — только `std::array` и встроенные массивы
- **Компактный размер** — ~240 строк кода

---

## Подключение

```cpp
#include "include/obfus.h"
```

Требуется компилятор с поддержкой C++20 (GCC 10+, Clang 12+, MSVC 19.28+).

---

## Основные макросы

### 1. `OBFS(str)` — Базовое обфускация

```cpp
auto secret = OBFS("My secret string");
printf("%s\n", static_cast<const char*>(secret));  // Выводит: My secret string
```

Шифрует строку на этапе компиляции с ключом, производным из хеша строки.

### 2. `OBFS_S(str, seed)` — Обфускация с пользовательским seed

```cpp
auto secret = OBFS_S("My secret", 0xDEADBEEF);
printf("%s\n", static_cast<const char*>(secret));
```

Добавляет дополнительную энтропию через 64-битный seed. Полезно для защиты от радужных таблиц.

### 3. `OBFS_F(str, fragments)` — Фрагментированная строка (String Stacking)

```cpp
// Разбивает строку на 4 фрагмента
auto secret = OBFS_F("This is a long secret string", 4);
printf("%s\n", static_cast<const char*>(secret));
```

Разбивает строку на N примерно равных фрагментов. Каждый фрагмент шифруется отдельно с уникальным ключом. В бинарнике строка не лежит непрерывно — это затрудняет статический анализ.

### 4. `OBFS_FS(str, fragments, seed)` — Фрагментированная с seed

```cpp
auto secret = OBFS_FS("Secret data", 3, 0xCAFEBABE);
```

Комбинация фрагментации и пользовательского seed.

### 5. `OBFS_ST(str1, str2, ...)` — Стекирование строк

```cpp
auto stacked = OBFS_ST("First string", "Second string", "Third");
printf("%s\n", stacked.get(0));  // "First string"
printf("%s\n", stacked.get(1));  // "Second string"
printf("%s\n", stacked.get(2));  // "Third"
```

Объединяет несколько строк в один обфусцированный массив фиксированной ёмкости (макс. 16 строк, 512 символов суммарно). Доступ к отдельным строкам через `get(index)`.

---

## Важно: использование с printf

Поскольку `printf` — variadic функция, **неявное приведение к `const char*` не сработает**. Нужен явный каст:

```cpp
// Правильно:
printf("%s\n", static_cast<const char*>(OBFS("hello")));

// Не сработает:
printf("%s\n", OBFS("hello"));  // мусор
```

Альтернатива — вызывать `.decrypt()` или `.c_str()` явно.

---

## Примеры использования

### Базовый пример

```cpp
#include "include/obfus.h"
#include <cstdio>

int main() {
    // Простое использование
    auto api_key = OBFS("sk-1234567890abcdef");
    printf("API Key: %s\n", static_cast<const char*>(api_key));
    
    // С seed для дополнительной защиты
    auto password = OBFS_S("super_secret_password", 0xBADFOOD);
    printf("Password: %s\n", static_cast<const char*>(password));
    
    return 0;
}
```

### Защита от статического анализа (фрагментация)

```cpp
// Длинная строка разбивается на части
auto connection_string = OBFS_F(
    "Server=192.168.1.100;Database=Production;User=admin;Password=P@ssw0rd;",
    5  // 5 фрагментов
);

// В бинарнике нет непрерывной строки "Server=192.168.1.100..."
printf("%s\n", static_cast<const char*>(connection_string));
```

### Стекирование конфиденциальных данных

```cpp
// Несколько строк в одной структуре
auto credentials = OBFS_ST(
    "admin",
    "P@ssw0rd123",
    "192.168.1.100",
    "3306"
);

// Доступ по индексу
printf("User: %s\n", credentials.get(0));
printf("Pass: %s\n", credentials.get(1));
printf("Host: %s\n", credentials.get(2));
printf("Port: %s\n", credentials.get(3));
printf("Count: %zu\n", credentials.count());
```

### Использование с WinAPI / системными вызовами

```cpp
#include <windows.h>

void hide_api_calls() {
    // Обфусцируем имена функций и DLL
    auto kernel32 = OBFS("kernel32.dll");
    auto load_lib = OBFS("LoadLibraryA");
    auto get_proc = OBFS("GetProcAddress");
    
    HMODULE hMod = LoadLibraryA(static_cast<const char*>(kernel32));
    FARPROC pFunc = GetProcAddress(hMod, static_cast<const char*>(load_lib));
    // ...
}
```

---

## Как это работает

### Алгоритм шифрования (RC4)

1. **Генерация ключа** — из seed и FNV-1a хеша строки создается 16-байтовый ключ
2. **Key Schedule (KSA)** — инициализируется S-блок RC4 (256 байт) на этапе компиляции
3. **Шифрование (PRGA)** — каждый байт строки XOR-ится с ключевым потоком RC4
4. **Хранение** — в бинарнике сохраняется зашифрованный массив + 16-байтовый ключ

### Расшифровка при использовании

При вызове `decrypt()` / `c_str()` / `operator const char*()`:
1. Восстанавливается S-блок из сохраненного ключа
2. Генерируется тот же ключевой поток RC4
3. Применяется обратный XOR
4. Результат кладётся в `thread_local` буфер
5. Возвращается указатель на расшифрованную строку

### Фрагментация (String Stacking)

Строка длины N разбивается на `fragments` частей:
- Базовый размер: `N / fragments`
- Первые `N % fragments` частей получают +1 байт
- Каждый фрагмент шифруется независимо с ключом `seed ^ hash ^ fragment_index`
- При расшифровке фрагменты собираются обратно

### Стекирование (StackedStrings)

- Фиксированная ёмкость: `StackedStrings<MaxStrings, TotalLen>`
- Макрос `OBFS_ST` использует `StackedStrings<16, 512>`
- Каждая строка шифруется отдельно с ключом `seed ^ hash(строка)` (seed=0 по умолчанию)
- Сохраняются смещения, длины и ключи для каждого элемента
- `get(index)` — runtime расшифровка конкретной строки

---

## Безопасность

| Аспект | Описание |
|--------|----------|
| **Алгоритм** | RC4 (потоковый шифр) |
| **Ключ** | 16 байт, производятся из seed + FNV-1a хеша |
| **Цель** | Защита от статического анализа, `strings`, `grep`, базовых дамперов |
| **Seed** | Добавляет энтропию, защищает от радужных таблиц |
| **Фрагментация** | Усложняет поиск строк в бинарнике (нет непрерывных байт) |
| **Thread-safety** | `thread_local` буферы — безопасно для многопоточности |

> ⚠️ **Важно**: Это обфускация, а не криптографически стойкое шифрование. RC4 имеет известные слабости. Защищает от ленивого статического анализа. При динамическом анализе (отладчик, дамп памяти) строки будут видны в расшифрованном виде.

---

## Ограничения

1. **Строковые литералы** — работает только с строковыми литералами (compile-time), не с `std::string` runtime
2. **Нет нуль-терминатора в зашифрованном виде** — длина известна на этапе компиляции
3. **C++20 обязателен** — требует `constexpr` улучшений C++20
4. **RC4** — не подходит для защиты высокосекретных данных длительно
5. **StackedStrings** — макс. 16 строк, суммарно 512 байт (настраиваемо в макросе)
6. **printf** — требует `static_cast<const char*>()`

---

## Сборка

```bash
# GCC
g++ -std=c++20 -O2 main.cpp -o app

# Clang
clang++ -std=c++20 -O2 main.cpp -o app

# MSVC
cl /std:c++20 /O2 main.cpp
```

Рекомендуется `-O2` или `-O3` для лучшей оптимизации constexpr кода.

---

## Структура файла

```
include/obfus.h
├── rc4_ksa()              // Key Schedule Algorithm (constexpr)
├── rc4_encrypt()          // Шифрование RC4 (constexpr)
├── fnv1a()                // FNV-1a хеш (constexpr)
├── expand_key()           // Расширение seed+hash в 16-байтовый ключ
├── ObfStr<N>              // Базовая обфусцированная строка
├── FragStr<N,Parts>       // Фрагментированная строка (compile-time)
├── StackedStrings<M,T>    // Стекированные строки (fixed capacity)
└── Макросы: OBFS, OBFS_S, OBFS_F, OBFS_FS, OBFS_ST
```

---

## Лицензия

Header-only, публичный домен / MIT. Используйте свободно.
