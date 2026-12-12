# Renga Security Quest

Инструмент аудита безопасности BIM-модели в Renga, контроля целостности отчёта по SHA-256 и адресного исправления уязвимых объектов с уровнем `Top_Secret` через транзакцию Renga.

## Возможности
- Подключение к активному экземпляру Renga через COM (`Renga.Application.1`).
- Поиск объектов со свойством `Security_Level = Top_Secret` и выявление проблем `Encryption_Status` (`Missing Encryption` при отсутствии, пустой строке, пробелах или значении `None` без учёта регистра).
- Формирование канонического JSON-отчёта (`reports/report.json`) и хеша SHA-256 (`reports/report.sha256`).
- Проверка целостности отчёта (`--verify`) по исходным байтам JSON с выводом `[SECURITY ALERT] Отчет был скомпрометирован!` при расхождении.
- Идемпотентное исправление (`--remediate`) уязвимых объектов из проверенного отчёта на значение `AES-256` в рамках `CreateOperation()` (`Start()` / `Apply()`, `Rollback()` при исключении) и `Save()`.
- Ведение журнала событий в `logs/audit.log`.

## Установка
1. Установить Python 3.12 и Renga (проверено на Renga Standard `9.4.34553.0`).
2. Установить зависимости:
   ```powershell
   python -m pip install -r requirements.txt