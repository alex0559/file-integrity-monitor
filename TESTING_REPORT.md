# Отчёт о тестировании

## 1. Объект тестирования

Десктопное средство контроля целостности (File Integrity Monitor). Проверялись функции, которые принимают внешние данные:

| Модуль | Функция | Что проверяется |
|---|---|---|
| Авторизация | `AuthService.register`, `login`, `logout`, `me`, `recover_device` | верные и неверные учётные данные, роль, чужое устройство, пустой токен |
| Пароль | `password_strength` | оценка сложности на границах длины |
| Целостность | `FileIntegrityChecker`, `DirectoryIntegrityChecker` | хеш SHA-256, неизменённый файл, пустой файл, файл из одного байта, пустой каталог |
| Конфигурация | `ConfigManager.parse_size`, `parse_period_days` | размеры и сроки хранения журнала |
| Обновление | `Manifest.from_dict`, `FileSource.load_manifest`, `version_less` | манифест, неверный `package_size`, сравнение версий |
| Сессия | `AuthService.me` | границы суток, месяца, високосного дня и года |
| Журнал | `LogAnalyzer._color` | цвет успешного и неуспешного входа |

## 2. Методика

Виды тестов: позитивные, негативные, краевые значения, property-based (Hypothesis) и фаззинг в течение 60 секунд.

Инструменты и версии (Python 3.12.0):

| Пакет | Версия |
|---|---|
| pytest | 9.2.0 |
| hypothesis | 6.170.15 |
| pytest-cov | 7.1.0 |

Atheris на этой машине не используется: ему нужен libFuzzer/LLVM, под Windows готовой сборки нет. Вместо него, как допускает п. 5.4 задания, случайные входы даёт Hypothesis, а отдельный прогон `python fuzz/fuzz_parsers.py -max_total_time=60` подаёт мусор в парсеры 60 секунд.

Запуск:

```text
python -m pytest -v --cov=core --cov=integrity_core --cov-report=term-missing
python fuzz/fuzz_parsers.py -max_total_time=60
```

## 3. Результаты

Полный прогон: **81 passed** за 26.95 с. Падений нет.

### 3.1. Функциональные тесты

| Тест | Тип | Результат |
|---|---|---|
| test_register_and_login_success | позитивный | PASS |
| test_default_admin_login | позитивный | PASS |
| test_me_returns_current_profile | позитивный | PASS |
| test_logout_ends_session | позитивный | PASS |
| test_hash_file_sha256_known_vector | позитивный | PASS |
| test_unchanged_file_status_ok | позитивный | PASS |
| test_manifest_from_valid_dict | позитивный | PASS |
| test_config_size_and_period | позитивный | PASS |
| test_version_order | позитивный | PASS |
| test_password_strength_excellent | позитивный | PASS |
| test_log_analyzer_marks_successful_auth | позитивный | PASS |
| test_register_rejects_empty_values | негативный | PASS |
| test_login_unknown_user | негативный | PASS |
| test_login_wrong_password | негативный | PASS |
| test_login_empty_credentials | негативный | PASS |
| test_register_duplicate_login | негативный | PASS |
| test_login_disabled_account | негативный | PASS |
| test_login_from_unknown_device | негативный | PASS |
| test_recovery_rejects_wrong_code | негативный | PASS |
| test_foreign_role_is_not_granted | негативный | PASS |
| test_me_without_token | негативный | PASS |
| test_me_unknown_token | негативный | PASS |
| test_logout_without_token | негативный | PASS |
| test_hash_missing_file | негативный | PASS |
| test_unsupported_hash_algorithm | негативный | PASS |
| test_modified_file_and_deleted_file | негативный | PASS |
| test_file_outside_baseline | негативный | PASS |
| test_manifest_path_missing | негативный | PASS |
| test_manifest_json_not_object | негативный | PASS |
| test_manifest_without_version | негативный | PASS |
| test_log_analyzer_marks_failed_auth | негативный | PASS |

### 3.2. Краевые значения

| Граница | Проверка | Результат |
|---|---|---|
| Логин короче 3 символов | `""`, `"a"`, `"ab"` отклоняются | PASS |
| Логин ровно 3 и 4 символа | `"abc"`, `"abcd"` принимаются | PASS |
| Пароль короче 4 символов | `""`, `"a"`, `"abc"` отклоняются | PASS |
| Пароль ровно 4 и 5 символов | `"abcd"`, `"abcde"` принимаются | PASS |
| Сложность пароля | длина 0, 1, 3 → 0; 4 и 7 → 1; 8 → 2 | PASS |
| Пустой файл | SHA-256 пустой строки `e3b0c442…b855` | PASS |
| Файл из 1 байта | хеш отличается от пустого файла | PASS |
| Коллекции | 0 файлов и пустой каталог → 0; один файл → 1 | PASS |
| Размер | `0B`, `1B`, `1023B`, `1KB` = 1024, `1024KB`, `1MB`, `1GB` | PASS |
| Неизвестная единица | `""`, `"nope"`, `"100TB"` → запасное значение 100MB | PASS |
| Срок журнала | `0d`, `1d`, `30d`, `365d`; пустое и `1w` → 30 | PASS |
| Версии | `1.9.0` < `1.10.0`; равные версии не меньше | PASS |
| 29 февраля 2024, 23:59:59 | сессия ещё жива | PASS |
| 1 марта 2024, 00:00:00 | сессия с истечением 29 февраля закрыта | PASS |
| Конец января / начало февраля | 31.01 23:59:59 жива, 01.02 00:00:00 после 31.01 закрыта | PASS |
| Конец года | 31.12 23:59:59 жива, 01.01 00:00:00 после 31.12 закрыта | PASS |
| 29 февраля 2023 | невисокосная дата не разбирается, сессия закрывается | PASS |

### 3.3. Фаззинг

Цель: `Manifest.from_dict`, `FileSource.load_manifest`, `ConfigManager.parse_size`, `parse_period_days`, `password_strength`, сравнение версий, разбор base64-подписи.

Первый прогон, до исправления:

```text
Фаззинг парсеров: 60.0 с, seed=20261113
Обработано входов: 9309
Падений: 2309
TypeError: int() argument must be a string, a bytes-like object or a real number, not 'dict'
```

Причина: в манифесте поле `package_size` передавалось в `int()` без проверки типа. Объект, список или байты давали необработанный `TypeError`.

Исправление: `_as_int` в `core/updater/models.py` принимает целое, конечное число и десятичную строку, а на остальных типах выбрасывает `ValueError`. Регрессия: `test_manifest_rejects_bad_package_size`.

Повторный прогон после исправления:

```text
Фаззинг парсеров: 60.0 с, seed=20261113
Обработано входов: 11550
Падений: 0
Необработанных падений нет.
```

Hypothesis (50 или меньше примеров на функцию) отдельно подтвердил, что те же парсеры не падают на случайных строках и словарях: 7 property-тестов, все PASS.

## 4. Найденные дефекты

Один дефект. Нечисловой `package_size` в манифесте обновления ронял разбор `TypeError`. Исправлено в этой же ветке, регрессионный тест проходит.

Задача на доске: **#11** (метка `bug`), если Issues созданы в порядке, описанном в конце отчёта.

## 5. Покрытие

```text
python -m pytest -v --cov=core --cov=integrity_core --cov-report=term-missing
```

Итог: **81 passed**, покрытие строк `core` и `integrity_core` — **38%** (2379 строк, не покрыто 1475). Ниже всего модули, которые гоняет только окно Tkinter: журнал на диске, установка обновления, самопроверка подписи. Покрыты разобранные здесь чистые функции и вход через временную SQLite.

## Задачи на Kanban

Существующие Issues репозитория занимают номера 1–5. Следующие пять задач практической и один дефект:

| Номер | Название | Статус после этой ветки |
|---|---|---|
| #6 | Функциональные позитивные тесты | закрыть |
| #7 | Функциональные негативные тесты | закрыть |
| #8 | Тесты краевых значений | закрыть |
| #9 | Фаззинг-тесты | закрыть |
| #10 | Отчёт о тестировании | закрыть |
| #11 | TypeError при нечисловом package_size | закрыть, метка bug |

Ветка: `test/6-software-testing`.
