# aes-keyvault — СР №2 «Створення безпечного модуля шифрування та управління ключами AES»

Виконав: Терещенко Валентин Володимирович, група БІКСб12340.д

Модуль шифрування файлів **AES-256-GCM** (сегментований режим STREAM) з керуванням ключами за схемою
envelope encryption: майстер-пароль → **Argon2id** → KEK → **AES Key Wrap (RFC 5649)** → версії ключів даних.
Режим **AES-CBC + HMAC-SHA256** залишено для сумісності; ECB, CFB, OFB свідомо не підтримуються
(їх властивості досліджено в `research/modes_lab.py`).

## Встановлення
```bash
python -m venv venv && . venv/bin/activate      # Windows: venv\Scripts\activate
pip install -r requirements.txt
python -m pytest -v                              # 31 автотест
python data/make_data.py                         # тестові дані (CSV, TXT)
python research/modes_lab.py                     # дослідження режимів → research/out/
dot -Tpng docs/architecture.dot -o docs/architecture.png   # схема (Graphviz)
```

## Використання (пароль вводиться приховано)
```bash
python app/keyvault_cli.py init                          # сховище vault/keystore.json
python app/keyvault_cli.py key new docs                  # ключ docs:v1 (AES-256)
python app/keyvault_cli.py enc data/zvit_lr45.docx out/zvit.kv --label docs
python app/keyvault_cli.py dec out/zvit.kv out/zvit.docx
python app/keyvault_cli.py key rotate docs               # docs:v1 → decrypt-only, docs:v2 active
python app/keyvault_cli.py rekey out/zvit.kv out/zvit2.kv --label docs
python app/keyvault_cli.py passwd                        # новий пароль, DEK переобгортаються
python app/keyvault_cli.py tamper out/zvit.kv out/bad.kv --where body
python app/keyvault_cli.py key list | info FILE | log
```

## Структура
```
keyvault/keyring.py    KMS: Argon2id, AES-KWP, версії ключів, ротація (ручна й автоматична), HMAC сховища
keyvault/container.py  контейнер .kv: AES-GCM-STREAM, AES-CBC+HMAC, rekey
keyvault/audit.py      журнал операцій без секретів
app/keyvault_cli.py    застосунок командного рядка
research/modes_lab.py  ECB/CBC/CFB/OFB/CTR/GCM: витік структури, поширення помилок, податливість, повтор IV, швидкодія
research/security_eval.py  реальні дані, 19 атак, унікальність nonce, вартість підбору пароля, швидкодія
tests/test_keyvault.py 31 тест pytest
docs/architecture.png  схема модуля
```

## Ключові рішення
| Параметр | Значення |
|---|---|
| KDF майстер-пароля | Argon2id, t=3, m=64 МіБ, p=4, сіль 16 Б |
| Ключі даних | AES-256 з `secrets.token_bytes`, версії `label:vN` |
| Зберігання | AES-KWP (RFC 5649) під KEK; HMAC-SHA256 усього keystore.json; атомарний запис, chmod 600 |
| Ротація | вручну (`key rotate`) або автоматично: 100 000 шифрувань / 90 днів; старі версії — decrypt-only |
| Шифрування | ключ файлу = HKDF(DEK, сіль 16 Б); сегменти по 64 КіБ, nonce = префікс‖лічильник‖ознака останнього |
| Цілісність | тег GCM кожного сегмента, заголовок = AAD; виявляє зміну, перестановку, обрізання, дописування |

Навчальний проєкт; для продуктивних систем ключі варто тримати в HSM / хмарному KMS.
