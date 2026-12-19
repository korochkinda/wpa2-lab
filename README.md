WPA/WPA2-Personal (PMKID/EAPOL) — лабораторная работа №2

Офлайн-проверка паролей WPA/WPA2-Personal: генератор тестовых данных, собственный проверяльщик паролей и сравнение с hashcat (режим -m 22000)


Что было сделано

В рамках лабораторной работы реализованы два модуля на Python:

1. Генератор тестовых данных (generator.py) — создаёт строку hc22000 для hashcat и словарь паролей. Поддерживает два сценария:
   pmkid — формат `WPA*01` (PMKID, запрашивается у точки доступа без рукопожатия);
   eapol — формат `WPA*02` (EAPOL Message 2 из 4-way handshake, с RSN IE и MIC).

2. Проверяльщик паролей (checker.py) — собственная реализация офлайн-перебора: читает .hc22000, определяет тип хеша (`01`/`02`), перебирает словарь и находит правильный пароль.

Криптографическая цепочка реализована по стандарту IEEE 802.11i: `PBKDF2-HMAC-SHA1 → PMK → PMKID` для PMKID-сценария и `PBKDF2 → PMK → PRF-512 → PTK → KCK → HMAC-SHA1 → MIC` для EAPOL-сценария.

Структура репозитория

| Файл | Назначение |
| `generator.py` | Генератор `test.hc22000` и словаря `pass.txt` |
| `checker.py` | Собственный офлайн-проверяльщик паролей |
| `test.hc22000` | Сгенерированная строка хеша |
| `pass.txt` | Словарь паролей |

Требования

- Python 3
- Hashcat ≥ 6.0
- Linux / WSL

Команды для запуска

PMKID-сценарий (WPA*01)
 1. Сгенерировать тестовые данные:
python3 generator.py --mode pmkid --wordlist-size 100000 --seed 42

2. Проверить своим чекером с замером времени:
time python3 checker.py test.hc22000 pass.txt

3. Проверить через hashcat:
time hashcat -m 22000 -a 0 --potfile-disable test.hc22000 pass.txt

EAPOL-сценарий (WPA*02)
1. Сгенерировать тестовые данные:
python3 generator.py --mode eapol --wordlist-size 100000 --seed 42

2. Проверить своим чекером:
time python3 checker.py test.hc22000 pass.txt

3. Проверить через hashcat:
time hashcat -m 22000 -a 0 --potfile-disable test.hc22000 pass.txt
