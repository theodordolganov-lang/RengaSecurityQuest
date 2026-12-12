# Renga Security Quest

Программа для аудита BIM-модели в Renga.

## Возможности
- Подключение к Renga.
- Чтение объектов и их свойств.
- Создание JSON-отчёта.
- Запись журнала работы.

## Установка
Установить Python 3.12 и Renga.
Выполнить:
python -m pip install -r requirements.txt

## Запуск
1. Открыть Renga и загрузить проект.
2. Выполнить:
python main.py

## Результаты
- reports/report.json — отчёт.
- logs/audit.log — журнал.

Программа не изменяет BIM-модель.
