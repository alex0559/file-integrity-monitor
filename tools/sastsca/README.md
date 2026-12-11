# sastsca — статический анализ кода (SAST) и зависимостей (SCA)

Учебный анализатор для ПЗ_7 (ООП в СЗИ). Проверяет исходный код проекта собственными
правилами и сопоставляет прямые зависимости с базой уязвимостей OSV. Python 3.10+,
внешних зависимостей нет: PyYAML используется, если установлен, иначе `.sastsca.yml`
читается встроенным разбором.

## Установка и запуск

```bash
cd tools/sastsca
python -m pip install -e .                              # появится команда sastsca
python -m sastsca scan --path ../.. --format json       # без установки
```

| Флаг | Смысл |
| --- | --- |
| `--path` | каталог проекта (по умолчанию текущий) |
| `--format` | `json` для CI, `md` для чтения человеком |
| `--fail-on` | порог, начиная с которого код возврата 1 (`high` по умолчанию) |
| `--min-severity` | минимальный уровень находок, попадающих в отчёт |
| `--output` | записать отчёт в файл вместо stdout |
| `--config` | явный путь к `.sastsca.yml` |
| `--no-sca` | только SAST |
| `--no-sca-network` | SCA по локальному кэшу и офлайн-базе, без запросов в сеть |

`sastsca rules` печатает список правил. Коды возврата: `0` — находок не ниже порога
нет; `1` — есть находки не ниже порога; `2` — ошибка выполнения (неверный путь,
сломанная конфигурация, нечитаемый манифест).

## Правила SAST

| ID | Уровень | Важность | CWE | Что ищет |
| --- | --- | --- | --- | --- |
| PY001 | AST | High | CWE-89 | SQL-запрос собран подстановкой строки (f-string, `%`, `.format`, конкатенация) и передан в `execute`/`executemany`/`executescript` |
| PY002 | AST | High | CWE-95 | `eval`/`exec` с нелитеральным аргументом |
| PY003 | AST | High | CWE-78 | `subprocess.*` с `shell=True`, `os.system`/`os.popen` с переменной командой |
| PY004 | AST | High | CWE-502 | `pickle.load(s)`, `marshal.loads`, `yaml.load` без `SafeLoader` |
| PY005 | AST | Low | CWE-396 | `except:` без типа или `except ...: pass` |
| PY006 | regex | High | CWE-798 | пароль/ключ/токен литералом в коде (значение маскируется в отчёте) |
| PY007 | regex | Medium | CWE-327 | `hashlib.md5`/`hashlib.sha1`, прямые вызовы `md5()`/`sha1()` |
| JS001 | regex | High | CWE-798 | секрет литералом в JS/Node-коде |
| JS002 | regex | High | CWE-95 | `eval(...)`, `new Function(...)`, строка в `setTimeout`/`setInterval` |
| JS003 | regex | Medium | CWE-79 | `innerHTML`/`outerHTML`/`document.write`/`insertAdjacentHTML` |
| JS004 | regex | Medium | CWE-327 | `createHash('md5'/'sha1')`, `crypto.md5`/`crypto.sha1` |

Итого 11 правил в двух языках (Python и JavaScript), из них 5 построены на AST.

### Уровни анализа

- **regex** — построчный поиск по шаблону. Дешёвый и быстрый, но не различает
  контекст, поэтому каждое такое правило имеет отсев ложных срабатываний
  (`is_candidate`): значения из окружения и `None`/`{}` не считаются секретом,
  строки комментариев игнорируются.
- **ast** — разбор `ast.parse` и обход дерева обработчиками `on_<ТипУзла>`. Правило
  понимает структуру вызова: параметризованный SQL `execute(sql, (a, b))` не
  помечается, `eval('1 + 1')` с литералом не помечается, учитываются имя вызываемого
  объекта (`subprocess.run`, `os.system`) и ключевой аргумент `shell=True`.

## SCA

1. `parsers/` читает `requirements.txt` (PEP 508, учитываются только точные `==`) и
   `package.json` (`dependencies`, `devDependencies`, `optionalDependencies`).
2. Каждая зависимость с закреплённой версией запрашивается в OSV:
   `POST https://api.osv.dev/v1/query` с `{"package": {"name", "ecosystem"}, "version"}`.
3. Ответы кэшируются в `.sastsca-cache/osv-<hash>.json` с TTL `cache_ttl_hours`,
   поэтому повторный прогон не требует сети.
4. Если сеть недоступна, используется офлайн-база `.sastsca-osv.json`
   (ключи `PyPI/<имя>/<версия>`), а в отчёт попадает предупреждение и `SCA: offline`.
5. Для каждой уязвимости в отчёт идут: пакет, версия, идентификатор (CVE, если он есть
   в `aliases`, иначе OSV ID), важность (`database_specific.severity`, затем
   CVSS-вектор), CWE из `database_specific.cwe_ids` и рекомендуемая безопасная версия
   из `ranges.events.fixed`.

## Формат находки

```json
{
  "rule_id": "PY001",
  "title": "Возможная SQL-инъекция",
  "severity": "HIGH",
  "category": "SAST",
  "cwe": "CWE-89",
  "level": "ast",
  "file": "core/auth_service.py",
  "line": 224,
  "column": 5,
  "message": "SQL-запрос собирается через подстановку строки: conn.execute(...)",
  "snippet": "conn.execute(f\"ALTER TABLE users ADD COLUMN {column} TEXT\")",
  "confidence": "MEDIUM",
  "fingerprint": "PY001:core/auth_service.py:224:5"
}
```

JSON-отчёт содержит `schema_version`, `tool`, `version`, `target`, `generated_at`,
`summary` (всего, по уровням, число зависимостей и находок SAST/SCA), `stats`,
`findings` и `dependencies`.

## Подавление ложных срабатываний

- комментарий в строке кода: `# nosec` (все правила) или `# nosec PY001`
  (только указанные; для JS — `// sast-ignore`);
- точечно по файлам в конфигурации:

  ```yaml
  rules:
    ignore:
      PY007:
        - tests/
  ```

- отключение правила целиком: `rules.disabled: [PY005]`;
- повышение порога отчёта: `min_severity: medium`.

## Тесты

```bash
python -m pytest -q
```

26 тестов: правила regex и AST (включая отсутствие ложных срабатываний на
параметризованном SQL и литеральном `eval`), обход файлов с `.gitignore`, парсеры
манифестов, сопоставление с OSV и коды возврата CLI.

## Ограничения

- Анализируются Python и JavaScript, другие языки не разбираются.
- Межфайлового анализа нет: источник данных в SQL-запросе не отслеживается, правило
  PY001 отмечает сам факт сборки запроса строкой, поэтому возможны ложные
  срабатывания на безопасных динамических DDL.
- JS разбирается только регулярными выражениями (AST нет).
- SCA видит только прямые зависимости из манифестов; транзитивные не разворачиваются.
- Диапазоны версий (`>=`, `^`) не проверяются: OSV требует точную версию.
- Правила эвристические: инструмент находит места для ручной проверки, а не заменяет
  аудит.
