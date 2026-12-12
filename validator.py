import json
import sys

def validate_report():
    print("--- ЗАПУСК АВТОТЕСТА ВАЛИДАЦИИ ОТЧЕТА ---")
    try:
        with open("report.json", "r", encoding="utf-8") as f:
            report = json.load(f)
        with open("answer_key.json", "r", encoding="utf-8") as f:
            answer = json.load(f)
    except FileNotFoundError as e:
        print(f"[ОШИБКА] Файл не найден: {e}")
        sys.exit(1)
    except json.JSONDecodeError:
        print("[ОШИБКА] Файл не является валидным JSON.")
        sys.exit(1)

    # Сортируем списки по id, чтобы порядок не влиял на сравнение
    try:
        report['top_secret'].sort(key=lambda x: x['id'])
        answer['top_secret'].sort(key=lambda x: x['id'])
        report['vulnerable_objects'].sort(key=lambda x: x['id'])
        answer['vulnerable_objects'].sort(key=lambda x: x['id'])
    except KeyError:
        print("[ОШИБКА] В JSON отсутствуют обязательные ключи top_secret или vulnerable_objects.")
        sys.exit(1)

    if report == answer:
        print("✅ [УСПЕХ] Отчет полностью совпадает с эталоном answer_key.json!")
    else:
        print("❌ [ОШИБКА] Отчет не совпадает с эталоном.")
        
        # Выводим точные различия для дебага
        print(f"\n[ОЖИДАЛОСЬ] top_secret: {len(answer['top_secret'])} объектов, vulnerable: {len(answer['vulnerable_objects'])}")
        print(f"[ПОЛУЧЕНО]  top_secret: {len(report.get('top_secret', []))} объектов, vulnerable: {len(report.get('vulnerable_objects', []))}")
        
        print("\n--- ДЕТАЛИ РАЗЛИЧИЙ ---")
        if report.get('top_secret') != answer.get('top_secret'):
            print("Ожидаемые Top_Secret:", json.dumps(answer.get('top_secret'), ensure_ascii=False))
            print("Ваши Top_Secret:", json.dumps(report.get('top_secret'), ensure_ascii=False))
        
        if report.get('vulnerable_objects') != answer.get('vulnerable_objects'):
            print("Ожидаемые уязвимые:", json.dumps(answer.get('vulnerable_objects'), ensure_ascii=False))
            print("Ваши уязвимые:", json.dumps(report.get('vulnerable_objects'), ensure_ascii=False))
            
        sys.exit(1)

if __name__ == "__main__":
    validate_report()
