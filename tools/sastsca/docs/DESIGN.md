# Проектирование: соответствие требований ПЗ_7 и модулей

Документ фиксирует, как требования п. 2.1–2.2 задания отображены на классы и
модули анализатора, и какие классы существующего приложения `proga` при этом
переиспользуются, а не дублируются.

## 1. Структура пакета (требование п. 2.2)

| Требование | Модуль | Ключевые сущности |
| --- | --- | --- |
| точка входа, разбор аргументов | `sastsca/cli.py`, `sastsca/__main__.py` | `build_parser`, `main`, `_apply_overrides`, `_run_sca` |
| обход файлов, `.gitignore` | `sastsca/walker.py` | `walk`, `GitIgnore`, `WalkResult` |
| парсеры манифестов (SCA) | `sastsca/parsers/` | `ManifestParser`, `RequirementsParser`, `PackageJsonParser`, `parse_manifests` |
| правила SAST (по модулю на семейство) | `sastsca/rules/` | `Rule`, `RegexRule`, `PythonAstRule`, `AstRuleVisitor`, реестр `ALL_RULE_CLASSES`, `select_rules` |
| движок, применение правил, агрегация | `sastsca/engine.py` | `ScanEngine`, `ScanStats`, `Suppression`, `parse_suppressions` |
| сопоставление с базой уязвимостей | `sastsca/sca.py` | `ScaScanner`, `OsvClient`, `OsvCache`, `ScaResult` |
| отчёты | `sastsca/reporters/` | `json_reporter.render`, `md_reporter.render`, `REPORTERS` |
| модели данных | `sastsca/models.py` | `Finding`, `Dependency`, `ScanReport`, `severity_rank`, `normalize_severity` |
| конфигурация | `sastsca/config.py` | `Config`, `ConfigError`, `parse_simple_yaml` |
| тесты | `tests/` | `test_rules.py`, `test_walker.py`, `test_sca.py`, `test_cli.py` |

## 2. Диаграмма классов (ООП-структура)

### 2.1. Иерархия пакета `sastsca`

```text
                         ┌───────────────────────────┐
                         │  cli.main / build_parser  │  точка входа, коды 0/1/2
                         └─────────────┬─────────────┘
                                       │
              ┌────────────────────────┼─────────────────────────┐
              ▼                        ▼                         ▼
     ┌─────────────────┐     ┌──────────────────┐      ┌──────────────────┐
     │    Config       │     │    ScanEngine    │      │   ScaScanner     │
     │ load/validate   │     │  .scan(target)   │      │  .scan(deps)     │
     └─────────────────┘     └───┬──────────┬───┘      └───┬──────────┬───┘
                                 │          │              │          │
                    ┌────────────▼──┐   ┌───▼──────────┐   │   ┌──────▼───────┐
                    │  walker.walk  │   │  Rule (ABC)  │   │   │  OsvClient   │
                    │  GitIgnore    │   │              │   │   │  .query()    │
                    │  WalkResult   │   └───┬──────┬───┘   │   └──────┬───────┘
                    └───────────────┘       │      │       │          │
                                    ┌───────▼──┐ ┌─▼─────────────┐   │ ┌▼─────────┐
                                    │RegexRule │ │ PythonAstRule │   │ │ OsvCache │
                                    └────┬─────┘ └───┬────────┬──┘   │ └──────────┘
                                         │           │        │      │
                     ┌───────────────────▼──┐  ┌─────▼────┐ ┌─▼──────┴───────┐
                     │ Js*Rule (4 класса)   │  │SQLi/Eval │ │ AstRuleVisitor │
                     │ Py*RegexRule (2)     │  │Subproc/  │ │ast.NodeVisitor │
                     └──────────────────────┘  │Pickle/   │ └────────────────┘
                                               │BareExcept│
                                               └──────────┘
              │                                        │
              ▼                                        ▼
     ┌──────────────────┐                    ┌──────────────────┐
     │   ScanReport     │◀───────────────────│    ScaResult     │
     │ Finding[]        │                    │ Finding[] + warn │
     │ Dependency[]     │                    └──────────────────┘
     └────────┬─────────┘
              │  (только чтение готовой модели)
     ┌────────▼──────────────────────────────┐
     │ REPORTING: json_reporter/md_reporter  │  файлов и сети не касаются
     └───────────────────────────────────────┘
```

Отношения:

* `ScanEngine` **использует** `walk()` (композиция) и **агрегирует** набор
  `Rule`; сам движок ни одного правила не содержит.
* `RegexRule` и `PythonAstRule` **наследуют** `Rule(ABC)`; все 11 правил —
  их подклассы (`JsHardcodedSecretRule`, `JsEvalRule`, `JsInnerHtmlRule`,
  `JsWeakCryptoRule` → `RegexRule`; `SqlInjectionRule`, `EvalExecRule`,
  `SubprocessShellRule`, `UnsafeDeserializationRule`, `BareExceptRule` →
  `PythonAstRule`; `HardcodedSecretRule`, `WeakCryptoRule` → `RegexRule`).
* `PythonAstRule` **делегирует** обход дерева `AstRuleVisitor` (`ast.NodeVisitor`),
  обработчики — методы `on_<ТипУзла>`.
* `ScaScanner` **владеет** `OsvClient`, `OsvClient` **владеет** `OsvCache`;
  результат сводится к `ScaResult` и попадает в тот же `ScanReport`, поэтому
  SAST- и SCA-находки фильтруются и печатаются одинаково.
* `ManifestParser` — базовый класс; `RequirementsParser` и `PackageJsonParser` —
  наследники; экземпляры подбирает `parse_manifests`.
* Отчётчики `json_reporter` / `md_reporter` **зависят только** от `ScanReport`
  (обратных связей нет, они не читают файлы и не ходят в сеть).
* `app_bridge` **зависит** от классов приложения `proga` и от `models`
  анализатора; обратной зависимости нет — приложение о нём не знает.

### 2.2. Переиспользование существующих классов приложения `proga`

Копий логики приложения в анализаторе нет. Мост — `sastsca/app_bridge.py`;
импорты внутри функций ленивые, поэтому пакет остаётся рабочим и вне `proga`
(тогда поднимается `AppBridgeError`).

| Существующий класс / функция приложения | Где живёт | Как переиспользуется в `sastsca` |
| --- | --- | --- |
| `core.updater.models.SbomComponent` | `core/updater/models.py` | `dependencies_to_components()` превращает `Dependency` анализатора в компоненты SBOM приложения; своей модели компонента анализатор не заводит |
| `core.updater.models.SbomReport` | `core/updater/models.py` | `build_sbom_report()` собирает отчёт, который рисует уже существующий `IntegrityGUI._fill_sbom_tree` / `_open_sbom_window` — второго SBOM-окна не заводится |
| `core.logger.SecurityLogger.log()` | `core/logger.py` | `log_scan_result()` пишет итог скана в штатный журнал ИБ (SQLite + файл + JSON/CSV/CEF); собственного логгера анализатор не создаёт |
| `core.paths.project_root()` | `core/paths.py` | `proga_root()` — единый способ определить корень проекта (работает и из сборки PyInstaller) |

Проверено выполнением (см. `docs/ОТЧЁТ.md`, раздел 5): тип созданного объекта —
`core.updater.models.SbomReport`, `summary()` отдаёт строку в формате приложения,
`SecurityLogger.log()` получает запись с `category`, `action`, `level`, `status`.

Осознанно **не** переиспользуется (и почему):

* `SelfIntegrityChecker` / `database.py` — проверяют хеши и ECDSA-подпись файлов
  приложения; к анализу исходного кода отношения не имеют, подмена смысла была бы
  хуже аккуратного разделения;
* `SbomChecker` — ходит в сеть за подписанным манифестом обновлений; у анализатора
  свой источник данных (OSV) и свой кеш, смешивать их нельзя;
* `ConfigManager` — хранит JSON-конфиг приложения; у анализатора другой контракт:
  формат `.sastsca.yml` и поиск конфига вверх по дереву.
  Поиск вверх не находит конфиг самого анализатора (`tools/sastsca/.sastsca.yml`), поэтому
  `core/security_scan._default_config_path()` явно проверяет сначала корень приложения, затем
  `tools/sastsca`, и передаёт найденный путь в `Config.load()` — прикладной запуск учитывает
  те же исключения, подавления и `fail_on`, что и CLI.
