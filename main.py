import argparse
import hashlib
import json
import logging
import sys
from pathlib import Path

import win32com.client


# Пути проекта
BASE_DIR = Path(__file__).resolve().parent
REPORT_DIR = BASE_DIR / "reports"
LOG_DIR = BASE_DIR / "logs"
BACKUP_PATH = BASE_DIR / "backups" / "security_audit_model_backup.rnp"

REPORT_PATH = REPORT_DIR / "report.json"
HASH_PATH = REPORT_DIR / "report.sha256"

REPORT_DIR.mkdir(exist_ok=True)
LOG_DIR.mkdir(exist_ok=True)

logging.basicConfig(
    filename=LOG_DIR / "audit.log",
    level=logging.INFO,
    format="%(asctime)s | %(levelname)s | %(message)s",
    encoding="utf-8"
)


# GUID рабочих пользовательских свойств
SECURITY_LEVEL_ID = (
    "{6F1D2C3A-8B4E-4A57-9C21-3E5D7A90B1F4}"
)

ENCRYPTION_STATUS_ID = (
    "{B7A94E52-0D3C-4F68-A1E9-52C8D4F6730B}"
)


def connect_to_renga():
    renga = win32com.client.GetActiveObject("Renga.Application.1")
    logging.info("Подключение к Renga успешно")
    return renga


def read_string_property(properties, property_id):
    """
    Возвращает значение строкового свойства.
    Если свойство отсутствует или пустое, возвращает None.
    """
    try:
        prop = properties.GetS(property_id)

        if prop is None or not prop.HasValue():
            return None

        value = prop.GetStringValue()

        if value is None:
            return None

        return str(value)

    except Exception:
        return None


def scan_model(renga):
    """Поиск Top_Secret и проверка Encryption_Status."""

    objects = renga.Project.Model.GetObjects()

    top_secret = []
    vulnerable_objects = []

    for i in range(objects.Count):
        obj = objects.GetByIndex(i)
        properties = obj.GetProperties()

        security_level = read_string_property(
            properties,
            SECURITY_LEVEL_ID
        )

        if security_level != "Top_Secret":
            continue

        object_id = int(obj.Id)
        object_name = obj.Name or f"Object_{object_id}"

        top_secret.append({
            "id": object_id,
            "name": object_name
        })

        encryption_status = read_string_property(
            properties,
            ENCRYPTION_STATUS_ID
        )

        if (
            encryption_status is None
            or not encryption_status.strip()
            or encryption_status.strip().lower() == "none"
        ):
            vulnerable_objects.append({
                "id": object_id,
                "name": object_name,
                "issue": "Missing Encryption"
            })

            logging.warning(
                "Уязвимый объект: ID=%s, имя=%s",
                object_id,
                object_name
            )

    return {
        "top_secret": top_secret,
        "vulnerable_objects": vulnerable_objects
    }


def canonical_json(data):
    """Формирование канонического JSON."""
    return json.dumps(
        data,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False
    ).encode("utf-8")


def save_report(report):
    """Сохранение отчёта и SHA-256."""

    report_bytes = canonical_json(report)

    digest = hashlib.sha256(report_bytes).hexdigest()

    REPORT_PATH.write_bytes(report_bytes)
    HASH_PATH.write_text(digest, encoding="ascii")

    logging.info("Отчёт сохранён")
    logging.info("SHA-256: %s", digest)

    print("Отчёт сохранён:", REPORT_PATH)
    print("SHA-256:", digest)


def verify_report():
    try:
        report_bytes = REPORT_PATH.read_bytes()
        expected_hash = HASH_PATH.read_text(encoding="ascii").strip()

        # Проверяем хеш исходных байтов файла, а не пересобранного JSON
        actual_hash = hashlib.sha256(report_bytes).hexdigest()

        if actual_hash != expected_hash:
            raise ValueError("Хеши не совпадают")

        # Дополнительно проверяем корректность JSON
        json.loads(report_bytes.decode("utf-8"))

        print("[OK] Целостность отчёта подтверждена")
        logging.info("Проверка SHA-256 успешна")
        return True

    except Exception as error:
        print("[SECURITY ALERT] Отчет был скомпрометирован!")
        logging.error("Проверка целостности не пройдена: %s", error)
        return False


def remediate(renga):
    print("\n=== REMEDIATION ===")

    if not REPORT_PATH.exists() or not HASH_PATH.exists():
        print("[ERROR] Отчёт или SHA-256 не найден.")
        return

    if not BACKUP_PATH.exists():
        print(f"[ERROR] Резервная копия модели не найдена: {BACKUP_PATH}")
        return

    raw = REPORT_PATH.read_bytes()
    expected_hash = HASH_PATH.read_text(encoding="ascii").strip()
    actual_hash = hashlib.sha256(raw).hexdigest()

    if actual_hash != expected_hash:
        print("[SECURITY ALERT] Отчет был скомпрометирован!")
        return

    try:
        report = json.loads(raw.decode("utf-8"))
        if not isinstance(report, dict):
            raise ValueError("Неверный формат отчёта")

        targets = report["vulnerable_objects"]
        top_secret_ids = {
            int(item["id"]) for item in report["top_secret"]
        }

        for item in targets:
            object_id = int(item["id"])
            if object_id not in top_secret_ids:
                raise ValueError(
                    f"Объект {object_id} отсутствует в top_secret"
                )

    except Exception as error:
        print(f"[ERROR] Некорректный отчёт: {error}")
        return

    project = renga.Project

    if not project.HasFile():
        print("[ERROR] Сначала сохрани проект Renga.")
        return

    if project.HasUnsavedChanges():
        print("[ERROR] Сначала сохрани изменения в Renga.")
        return

    objects = project.Model.GetObjects()
    objects_by_id = {}
    for i in range(objects.Count):
        obj = objects.GetByIndex(i)
        objects_by_id[int(obj.Id)] = obj

    updates = []

    for item in targets:
        object_id = int(item["id"])

        if object_id not in objects_by_id:
            print(f"[ERROR] Объект {object_id} не найден.")
            return

        obj = objects_by_id[object_id]
        properties = obj.GetProperties()

        security = read_string_property(
            properties, SECURITY_LEVEL_ID
        )

        if security != "Top_Secret":
            print(f"[ERROR] Объект {object_id} больше не Top_Secret.")
            return

        encryption_property = properties.GetS(ENCRYPTION_STATUS_ID)

        if encryption_property is None:
            print(f"[ERROR] У объекта {object_id} отсутствует свойство Encryption_Status.")
            return

        old_value = (
            encryption_property.GetStringValue()
            if encryption_property.HasValue()
            else None
        )

        if old_value is None or old_value.strip().lower() in ("", "none"):
            updates.append((obj, encryption_property, object_id, old_value))

    if not updates:
        print("[OK] Исправления не требуются.")
        return

    operation = project.CreateOperation()

    try:
        operation.Start()

        for obj, encryption_property, object_id, old_value in updates:
            encryption_property.SetStringValue("AES-256")
            print(
                f"Объект {object_id}: {old_value!r} -> 'AES-256'"
            )

        operation.Apply()
        project.Save()

        print(f"[OK] Исправлено объектов: {len(updates)}")

    except Exception as error:
        try:
            operation.Rollback()
        except Exception:
            pass

        logging.exception("Ошибка исправления модели")
        print(f"[ERROR] Исправление отменено: {error}")


def main():
    parser = argparse.ArgumentParser(
        description="Renga Security Quest"
    )

    parser.add_argument(
        "--verify",
        action="store_true",
        help="Проверить целостность отчёта"
    )

    parser.add_argument(
        "--remediate",
        action="store_true",
        help="Исправить уязвимые объекты в модели Renga"
    )

    args = parser.parse_args()

    print("=== RENGA SECURITY QUEST ===")

    try:
        if args.verify:
            sys.exit(0 if verify_report() else 1)

        renga = connect_to_renga()

        if args.remediate:
            remediate(renga)
            return

        report = scan_model(renga)

        print("Объектов Top_Secret:", len(report["top_secret"]))
        print(
            "Уязвимых объектов:",
            len(report["vulnerable_objects"])
        )

        save_report(report)

        logging.info("Аудит успешно завершён")

    except Exception:
        logging.exception("Ошибка выполнения аудита")
        print("Ошибка! Подробности в logs/audit.log")
        sys.exit(1)


if __name__ == "__main__":
    main()