# Лабораторна робота №3

## Інформація про студента

- Студент: Саноцький Михайло
- Група: КБ-22
- Варіант: 14

## Предметна область

Реєстр ризиків контейнерної конфігурації.
Категорії: image, runtime, secrets.
Одиниця вимірювання: score.
Діапазон оцінок: 0-10.
Поріг ризику: 6.0.

## Встановлення залежностей

python -m pip install -r requirements.txt

## Початкове заповнення бази

python -m labs.lab03.seed

## Запуск сервера

python -m uvicorn labs.lab03.main:app --reload --host 127.0.0.1 --port 8000

## Документація

http://127.0.0.1:8000/docs
http://127.0.0.1:8000/openapi.json

## API

GET /ping
GET /student
GET /categories
POST /categories
DELETE /categories/{category_id}
GET /records
GET /records/{record_id}
POST /records
PUT /records/{record_id}
DELETE /records/{record_id}
POST /records/bulk

## Приклади запитів

GET /records?category_id=1&status=new&min_value=6
GET /records?limit=2&offset=2
GET /records/1

POST /records
{"code":"V14-TEST","title":"Test audit","category_id":1,"value":7.5,"status":"new"}

## Безпека

- Параметризовані SQL-запити.
- Валідація даних через Pydantic.
- Контроль зовнішніх ключів.
- Атомарні транзакції та rollback.
- Обробка HTTP-помилок.

## Перевірка стилю

ruff check .
ruff format --check .
