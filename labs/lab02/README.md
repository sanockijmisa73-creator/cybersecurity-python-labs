# Лабораторна робота №2

Саноцький Михайло, КБ-22. Варіант 14 — агрегатор інцидентів та сповіщень EDR / Антивіруса.

## Середовище
З кореня наявного репозиторію, в активованому віртуальному середовищі:

```powershell
python -m pip install -r requirements.txt
```

## Структура
- `main.py` — команди `demo` і `analyze` через argparse.
- `task1.py` — User, Admin, Session, AuditLog, UserAccount.
- `task2.py` — аналіз і агрегація EDR-подій.
- `data/data_v14/edr_alerts.json` — оригінальний навчальний файл з архіву lab2_data.zip.
- `data/data_v14/edr_summary.csv`, `data/data_v14/edr_audit.log` — створюються під час аналізу.

## Запуск
```powershell
python -m labs.lab02.main demo
python -m labs.lab02.main analyze --edr-log labs/lab02/data/data_v14/edr_alerts.json --min-severity High --out-csv labs/lab02/data/data_v14/edr_summary.csv --log-file labs/lab02/data/data_v14/edr_audit.log
```

`--edr-log` — JSON-масив з полями AlertID, Timestamp, Hostname, ThreatName, Severity, ActionTaken; `--min-severity` — мінімальний рівень (Low, Medium, High, Critical; типово Low); `--out-csv` — агрегований звіт; `--log-file` — журнал. Розподіл критичності виводиться для всіх подій, решта статистики та CSV — для подій, що пройшли фільтр. Неліквідованими вважаються всі події, дія яких не Quarantined і не Deleted, відповідно до методички. CSV містить групи за хостом і типом загрози, кількості за рівнями, загальну та неліквідовану кількість. Невідомі аргументи, рівні та відсутні обов'язкові параметри відхиляються argparse; некоректні дані чи помилки файлової системи логуються з ненульовим кодом завершення.

## Перевірка
```powershell
ruff check .
ruff format --check .
```

Використовуються лише навчальні дані; реальні журнали або секрети не публікуються.
