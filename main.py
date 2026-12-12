import json
import hashlib
import logging
import os
import sys
import shutil
from datetime import datetime

try:
    import win32com.client
    import pythoncom
except ImportError:
    print("Ошибка: не установлена библиотека pywin32. Выполни: python -m pip install pywin32")
    sys.exit(1)

# --- НАСТРОЙКА ЛОГИРОВАНИЯ (ГОСТ 5.18, 5.20) ---
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler("app.log", encoding="utf-8"),
        logging.StreamHandler(sys.stdout)
    ]
)

# ==========================================
# ЭТАП 3: КОНТРОЛЬ ЦЕЛОСТНОСТИ
# ==========================================
def get_canonical_hash(data: dict) -> str:
    """Вычисляет канонический SHA-256 хеш от словаря."""
    canonical_json = json.dumps(data, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical_json.encode('utf-8')).hexdigest()

def save_report(data: dict):
    """Сохраняет отчет и его хеш в файлы."""
    try:
        with open("report.json", "w", encoding="utf-8") as f:
            json.dump(data, f, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
        file_hash = get_canonical_hash(data)
        with open("report.sha256", "w", encoding="utf-8") as f:
            f.write(file_hash)
        logging.info(f"Отчет сохранен. SHA-256: {file_hash}")
    except Exception as e:
        logging.error(f"Ошибка при сохранении отчета: {e}")

def verify_integrity() -> bool:
    """Проверяет целостность отчета по хешу."""
    try:
        if not os.path.exists("report.json") or not os.path.exists("report.sha256"):
            logging.error("Файлы отчета или хеша не найдены.")
            return False
        with open("report.json", "r", encoding="utf-8") as f:
            data = json.load(f)
        with open("report.sha256", "r", encoding="utf-8") as f:
            expected_hash = f.read().strip()
        actual_hash = get_canonical_hash(data)
        if actual_hash != expected_hash:
            print("\n[SECURITY ALERT] Отчет был скомпрометирован!")
            logging.critical("[SECURITY ALERT] Отчет был скомпрометирован!")
            return False
        logging.info("Проверка целостности пройдена. Хеши совпадают.")
        return True
    except Exception as e:
        logging.error(f"Ошибка при проверке целостности: {e}")
        return False

# ==========================================
# ЭТАП 4: ВАЛИДАЦИЯ И БЕЗОПАСНОЕ ИСПРАВЛЕНИЕ
# ==========================================
def validate_report_schema(data: dict) -> bool:
    """Проверяет схему JSON по контракту."""
    if not isinstance(data, dict): return False
    if "top_secret" not in data or not isinstance(data["top_secret"], list): return False
    if "vulnerable_objects" not in data or not isinstance(data["vulnerable_objects"], list): return False
    for obj in data["vulnerable_objects"]:
        if "id" not in obj or "name" not in obj or "issue" not in obj: return False
        if obj["issue"] != "Missing Encryption": return False
    logging.info("Валидация схемы JSON прошла успешно.")
    return True

def remediate_vulnerabilities():
    """Безопасно применяет AES-256 к уязвимым объектам через транзакцию."""
    logging.info("=== ЗАПУСК МОДУЛЯ ИСПРАВЛЕНИЯ ===")
    
    # 1. Проверка целостности
    if not verify_integrity():
        logging.error("Исправление отменено: файл отчета скомпрометирован.")
        return False
        
    # 2. Валидация схемы
    with open("report.json", "r", encoding="utf-8") as f:
        report_data = json.load(f)
    if not validate_report_schema(report_data):
        logging.error("Исправление отменено: JSON не соответствует контракту.")
        return False

    pythoncom.CoInitialize()
    try:
        app = win32com.client.GetActiveObject("Renga.Application.1")
        project = app.Project
        
        # Защита от конфликтов транзакций
        if hasattr(project, 'HasActiveOperation') and project.HasActiveOperation():
            logging.error("Исправление отменено: в проекте уже есть активная операция.")
            return False
        
        model = project.Model
        
        # Создаем операцию (транзакцию) через объект project
        operation = project.CreateOperation()
        operation.Start()
        
        changes_made = False
        objects = model.GetObjects()
        count = objects.Count
        
        # Получаем список ID уязвимых объектов из отчета
        vulnerable_ids = [obj["id"] for obj in report_data["vulnerable_objects"]]
	
        
        for i in range(count):
            obj = objects.GetByIndex(i)
            if not obj: continue
            
            if obj.Id in vulnerable_ids:
                prop_container = obj.GetProperties()
                ids = prop_container.GetIds()
                
                for j in range(ids.Count):
                    prop_id = ids.GetS(j)
                    prop = prop_container.GetS(prop_id)
                    
                    if prop and prop.Name == "Encryption_Status":
                        # Читаем текущее значение (было)
                        try:
                            old_val = prop.GetStringValue()
                        except:
                            old_val = "None"
                        
                        # Идемпотентность (ГОСТ 5.5): если уже AES-256, пропускаем
                        if old_val == "AES-256":
                            logging.info(f"Объект {obj.Id} уже имеет статус AES-256. Пропуск.")
                            break
                            
                        # Записываем новое значение (стало)
                        try:
                            prop.SetStringValue("AES-256")
                            logging.info(f"Объект {obj.Id}: Encryption_Status изменен: '{old_val}' -> 'AES-256'")
                            changes_made = True
                        except Exception as e:
                            logging.error(f"Не удалось изменить свойство объекта {obj.Id}: {e}")
                        break
                        
        # Применяем транзакцию
        if changes_made:
            operation.Apply()
            logging.info("Транзакция успешно применена. Изменения сохранены в модели.")
        else:
            logging.info("Изменений не требовалось (все объекты уже защищены).")
            # Если изменений нет, операцию можно не применять. 
            # В некоторых API нужно вызвать operation.Rollback(), но в Renga достаточно просто не вызывать Apply().
            
        return True
        
    except Exception as e:
        logging.error(f"Ошибка при исправлении: {e}")
        return False
    finally:
        pythoncom.CoUninitialize()

# ==========================================
# БОНУС: РЕЗЕРВНОЕ КОПИРОВАНИЕ МОДЕЛИ
# ==========================================
def backup_model(model_path: str) -> str:
    try:
        if not os.path.exists(model_path):
            return None
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        backup_dir = "backups"
        if not os.path.exists(backup_dir): os.makedirs(backup_dir)
        backup_path = os.path.join(backup_dir, f"project_backup_{timestamp}.rnp")
        shutil.copy2(model_path, backup_path)
        logging.info(f"Создана резервная копия модели: {backup_path}")
        return backup_path
    except Exception as e:
        logging.error(f"Ошибка при создании резервной копии: {e}")
        return None

# ==========================================
# ЭТАПЫ 1 и 2: ЧТЕНИЕ ДАННЫХ ИЗ RENGA
# ==========================================
def get_all_properties(obj):
    result = {}
    try:
        prop_container = obj.GetProperties()
        if not prop_container: return result
        ids = prop_container.GetIds()
        for i in range(ids.Count):
            prop_id_str = ids.GetS(i)
            prop = prop_container.GetS(prop_id_str)
            if prop:
                name = prop.Name
                value = None
                try:
                    if prop.Type == 2: value = prop.GetStringValue()
                    elif prop.Type == 1: value = prop.GetDoubleValue()
                    elif prop.Type == 7: value = prop.GetIntegerValue()
                except: value = None
                
                if value is not None:
                    # Защита от перезаписи непустого значения пустым
                    if str(value).strip() == "" and name in result and str(result[name]).strip() != "":
                        continue
                    result[name] = value
    except Exception:
        pass
    return result

def analyze_renga_model():
    top_secret_list = []
    vulnerable_list = []
    pythoncom.CoInitialize()
    try:
        try:
            app = win32com.client.GetActiveObject("Renga.Application.1")
        except: return None
            
        project = app.Project
        if not project: return None
        model = project.Model
        objects = model.GetObjects()
        
        logging.info(f"Начинаем обход модели. Найдено объектов: {objects.Count}")

        for i in range(objects.Count):
            try:
                obj = objects.GetByIndex(i)
                if not obj: continue
                obj_id = obj.Id
                obj_name = (obj.Name if obj.Name else f"Object_{obj_id}").replace(',', '.')
                
                props = get_all_properties(obj)
                
                sec_level_val = None
                for key, val in props.items():
                    if key.lower() == "security_level":
                        sec_level_val = val; break
                if sec_level_val is None: continue

                if str(sec_level_val).strip() == "Top_Secret":
                    top_secret_list.append({"id": obj_id, "name": obj_name})
                    logging.info(f"Найден Top_Secret объект: ID={obj_id}")
                    
                    enc_status_val = None
                    for key, val in props.items():
                        if key.lower() == "encryption_status":
                            enc_status_val = val; break

                    is_vulnerable = False
                    if enc_status_val is None: is_vulnerable = True
                    else:
                        enc_str = str(enc_status_val).strip()
                        if enc_str == "" or enc_str.lower() == "none": is_vulnerable = True
                            
                    if is_vulnerable:
                        vulnerable_list.append({"id": obj_id, "name": obj_name, "issue": "Missing Encryption"})
                        logging.warning(f"Уязвимый объект: ID={obj_id}")
            except Exception as e:
                logging.error(f"Ошибка при обработке объекта {i}: {e}")
                continue

        return {"top_secret": top_secret_list, "vulnerable_objects": vulnerable_list}
    except Exception as e:
        logging.error(f"Критическая ошибка: {e}")
        return None
    finally: 
        pythoncom.CoUninitialize()

# ==========================================
# ГЛАВНЫЙ БЛОК ЗАПУСКА
# ==========================================
if __name__ == "__main__":
    print("\n--- НАЧАЛО РАБОТЫ СКРИПТА ---")
    MODEL_PATH = r"C:\RengaSecurityQuest\backups\security_audit_model_backup.rnp" 
    
    # 1. Бэкап
    backup_model(MODEL_PATH)
    
    # 2. Анализ (Этапы 1 и 2)
    logging.info("Запуск анализа модели...")
    report_data = analyze_renga_model()
    
    if report_data:
        save_report(report_data)
        
        # 3. Исправление (Этап 4)
        logging.info("Запуск модуля безопасного исправления...")
        remediate_vulnerabilities()
    else:
        logging.error("Не удалось сформировать отчет. Проверьте Renga.")
        
    print("--- КОНЕЦ РАБОТЫ СКРИПТА ---\n")
