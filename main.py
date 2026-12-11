
import json
import logging
from pathlib import Path
from datetime import datetime, timezone

import win32com.client


BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
LOG_DIR = BASE_DIR / "logs"

REPORT_DIR.mkdir(exist_ok=True)
LOG_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    filename=LOG_DIR / "audit.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    encoding="utf-8"
)


def connect_to_renga():
    """Подключение к уже запущенному Renga."""
    renga = win32com.client.GetActiveObject(
        "Renga.Application.1"
    )
    logging.info("Подключение к Renga успешно")
    return renga


def scan_model(renga):
    """Чтение объектов и их свойств без изменения модели."""
    objects = renga.Project.Model.GetObjects()

    results = []
    findings = []

    for i in range(objects.Count):
        obj = objects.GetByIndex(i)

        object_data = {
            "id": obj.Id,
            "name": obj.Name,
            "object_type": obj.ObjectTypeS,
            "properties": []
        }

        properties = obj.GetProperties()
        property_ids = properties.GetIds()

        for j in range(property_ids.Count):
            property_id = property_ids.GetS(j)
            prop = properties.GetS(property_id)

            has_value = prop.HasValue()

            property_data = {
                "id": property_id,
                "name": prop.Name,
                "type": prop.Type,
                "has_value": has_value
            }

            object_data["properties"].append(property_data)

            if not has_value:
                findings.append({
                    "object_id": obj.Id,
                    "object_name": obj.Name,
                    "property_id": property_id,
                    "property_name": prop.Name,
                    "type": "empty_property",
                    "status": "requires_review"
                })

        results.append(object_data)

    return results, findings


def main():
    print("=== RENGA SECURITY QUEST ===")

    try:
        renga = connect_to_renga()

        objects, findings = scan_model(renga)

        report = {
            "generated_at": datetime.now(timezone.utc).isoformat(),
            "renga_version": renga.VersionS,
            "total_objects": len(objects),
            "total_findings": len(findings),
            "objects": objects,
            "findings": findings
        }

        report_path = REPORT_DIR / "report.json"

        with open(report_path, "w", encoding="utf-8") as file:
            json.dump(
                report,
                file,
                ensure_ascii=False,
                indent=4
            )

        logging.info("Аудит завершён")
        logging.info("Объектов проверено: %s", len(objects))
        logging.info("Требуют проверки: %s", len(findings))

        print(f"Renga: {report['renga_version']}")
        print(f"Объектов проверено: {len(objects)}")
        print(f"Требуют проверки: {len(findings)}")
        print(f"Отчёт сохранён: {report_path}")

    except Exception:
        logging.exception("Ошибка выполнения аудита")
        print("Ошибка! Подробности находятся в logs/audit.log")


if __name__ == "__main__":
    main()
