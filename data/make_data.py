#!/usr/bin/env python3
"""Генерує тестові дані для research/security_eval.py (детерміновано, seed=42)."""
import csv
import os
import random

HERE = os.path.dirname(os.path.abspath(__file__))
random.seed(42)
cities = ["Київ", "Львів", "Одеса", "Харків", "Дніпро", "Вінниця", "Полтава"]
with open(os.path.join(HERE, "payments.csv"), "w", newline="", encoding="utf-8") as f:
    w = csv.writer(f)
    w.writerow(["id", "дата", "місто", "рахунок", "сума_грн", "призначення"])
    for i in range(1, 30001):
        w.writerow([i, f"2026-{random.randint(1, 12):02d}-{random.randint(1, 28):02d}", random.choice(cities),
                    f"UA{random.randint(10 ** 26, 10 ** 27 - 1)}", f"{random.randint(100, 500000) / 100:.2f}",
                    random.choice(["оплата послуг", "зарплата", "повернення", "оренда"])])
with open(os.path.join(HERE, "notes_uk.txt"), "w", encoding="utf-8") as f:
    f.write("Службова записка: доступ до серверної кімнати №305 надається лише після погодження з відділом ІБ.\n" * 40)
open(os.path.join(HERE, "empty.txt"), "w").close()
print("створено: payments.csv, notes_uk.txt, empty.txt (додайте власні файли, напр. .docx, .jpg)")
