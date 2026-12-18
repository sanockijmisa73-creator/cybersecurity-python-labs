# Лабораторна робота №4 — інтеграція із зовнішніми Web API та автоматизоване тестування Python-коду

Саноцький Михайло, КБ-22, варіант 14.

## Встановлення

З кореня `cybersecurity-python-labs`, в активованому `.venv` (Python 3.12 або новіший):

```powershell
python -m pip install -r requirements.txt
```

Потрібні Requests 2.x, pytest та Ruff. Номер варіанта читається з `shared/student.py`, де `VARIANT_NUMBER = 14`. Робота не залежить від бази даних лабораторної №3.

## Запуск

Локальний режим (без мережі):

```powershell
python -m labs.lab04.main --cve CVE-2099-10001 --input labs/lab04/data/nvd_sample.json
```

Синтетична відповідь відтворена за демонстраційними даними методички; це не справжня вразливість. Очікується `score: 9.8`, `observed: HIGH`, `decision: other`.

Мережевий режим — лише один ручний запит, після ознайомлення з [правилами NVD](https://nvd.nist.gov/developers/start-here):

```powershell
python -m labs.lab04.main --cve CVE-2021-44228
```

Ключ необов'язковий. Якщо непорожня змінна середовища `NVD_API_KEY` існує, клієнт передає її в заголовку `apiKey`. Не записуйте ключ у Git або звіт. Клієнт використовує GET, параметр `cveId`, таймаут `(3.05, 10)`, не приймає перенаправлення і залишає стандартну перевірку TLS.

## Правило і формат звіту

Варіант 14: `baseScore >= 6.0` та `availabilityImpact == "LOW"` у вибраній оцінці CVSS v3.1. Метрика описує вплив на доступність компонента; LOW означає обмежене зниження доступності. Вибирається перша Primary, за її відсутності — перша оцінка v3.1.

JSON завжди містить `cve_id`, `variant`, `description`, `vuln_status`, `cvss_version`, `score`, `score_source`, `vector`, `rule` (`threshold`, `field`, `expected`), `observed`, `decision`. Відсутні дані позначаються `null`. Стани: `not_found`, `rejected`, `insufficient_data`, `review`, `other`. Код виходу 0 — сформовано звіт; 1 — помилка отримання, читання або даних; 2 — неправильні аргументи чи варіант. Помилки спрямовуються в stderr.

## Перевірка

```powershell
python -m pytest labs/lab04/tests -q
ruff check labs/lab04
ruff format --check labs/lab04
```

Тести ізолюють мережу через autouse-фікстуру, перевіряють граничні значення 5.9, 6.0, 6.1, відсутні/некоректні дані, вибір Primary, HTTP-клієнт і CLI. На захисті можна показати успішний `test_threshold` та обробку помилкового сценарію `test_bad_impact` або `test_http_error`. Усі ці тести мають проходити, зокрема ті, що перевіряють очікувану помилку.
