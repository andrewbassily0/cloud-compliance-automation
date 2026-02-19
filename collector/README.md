# SeHE Compliance Collector

مجموعة شاملة من الاختبارات التلقائية للتحقق من الامتثال لسياسات SeHE الفنية.

## 📋 نظرة عامة

يحتوي Collector على **40+ اختبار** تغطي جميع الضوابط الفنية المطبقة في المرحلة الأولى:

### المجالات المغطاة:

1. **Authentication & Authorization** (12 اختبار)
   - REQ-001: RBAC
   - REQ-002: Automatic Logoff
   - REQ-006: Authentication
   - REQ-028: Break-glass
   - REQ-029: Break-glass Audit
   - REQ-030: Session Timeout
   - REQ-032: MFA
   - REQ-036: Certificate Authentication
   - REQ-041: ABAC
   - REQ-042: User-Role Assignment

2. **Data Management** (12 اختبار)
   - REQ-005: Data Integrity (SHA-256)
   - REQ-010: Soft Delete
   - REQ-011: Versioning
   - REQ-040: Data Classification

3. **Audit & Logging** (10 اختبارات)
   - REQ-003: Audit Logs Enabled
   - REQ-045: Record All Activity
   - REQ-048: Audit Log Content
   - REQ-029: Break-glass Audit
   - REQ-050: Audit Log Protection
   - REQ-057: Audit Trail Integrity

4. **System & Infrastructure** (10 اختبارات)
   - REQ-055: Unique User ID
   - System Health
   - Security Headers
   - Error Handling
   - Concurrency

---

## 🚀 التشغيل السريع

### المتطلبات:
- Python 3.8+
- HIS mock running على `http://localhost:8080`

### الخطوات:

```bash
# 1. تأكد من تشغيل HIS mock
cd ../testbed
docker-compose up -d

# 2. شغل الاختبارات
cd ../collector
./run_tests.sh
```

---

## 📊 التقارير

يولد Collector تقريرين:

### 1. HTML Report
```
reports/test_report.html
```
- تقرير تفاعلي بصري
- يفتح تلقائيًا في المتصفح
- يحتوي على تفاصيل كل اختبار

### 2. JSON Report
```
reports/test_report.json
```
- تقرير منظم للبرمجة
- يحتوي على جميع البيانات
- مناسب للتكامل مع CI/CD

---

## 🧪 تشغيل اختبارات محددة

### حسب الملف:
```bash
pytest tests/test_authentication.py -v
```

### حسب المجال:
```bash
# Authentication tests
pytest -m auth -v

# Data management tests
pytest -m data -v

# Audit tests
pytest -m audit -v

# System tests
pytest -m system -v
```

### اختبار واحد:
```bash
pytest tests/test_authentication.py::TestAuthentication::test_req006_authentication_required -v
```

---

## 📁 البنية

```
collector/
├── tests/                      # ملفات الاختبارات
│   ├── conftest.py            # إعدادات pytest
│   ├── test_authentication.py # اختبارات المصادقة (12)
│   ├── test_data_management.py# اختبارات البيانات (12)
│   ├── test_audit.py          # اختبارات التدقيق (10)
│   └── test_system.py         # اختبارات النظام (10)
├── utils/                      # أدوات مساعدة
│   ├── __init__.py
│   └── test_helpers.py        # SeHETestClient
├── reports/                    # التقارير المولدة
│   ├── test_report.html
│   └── test_report.json
├── requirements.txt            # المتطلبات
├── run_tests.sh               # سكريبت التشغيل
└── README.md                  # هذا الملف
```

---

## 🛠️ الأدوات المستخدمة

- **pytest**: إطار الاختبار
- **pytest-html**: تقارير HTML
- **pytest-json-report**: تقارير JSON
- **requests**: HTTP client
- **colorama**: ألوان الطرفية
- **tabulate**: جداول منسقة

---

## 📝 كتابة اختبارات جديدة

### مثال:

```python
import pytest
from utils import SeHETestClient

class TestNewRequirement:
    def setup_method(self):
        self.client = SeHETestClient()
    
    def test_req999_new_requirement(self):
        """REQ-999: Description of requirement"""
        # Login
        success, data = self.client.login(
            "doctor1",
            "doctorpass",
            client_cert="mock-cert-123"
        )
        assert success
        
        # Test requirement
        # ...
```

---

## 🎯 معايير النجاح

### المرحلة الأولى:
- ✅ 40+ اختبار
- ✅ 95%+ نسبة نجاح
- ✅ تغطية 18 متطلبًا

### المرحلة الثانية (المستهدفة):
- 🎯 60+ اختبار
- 🎯 95%+ نسبة نجاح
- 🎯 تغطية 32 متطلبًا

---

## 🔧 استكشاف الأخطاء

### المشكلة: HIS mock غير متاح
```bash
# تأكد من تشغيل Docker
cd ../testbed
docker-compose ps

# أعد التشغيل إذا لزم
docker-compose restart his-mock
```

### المشكلة: فشل الاختبارات
```bash
# شغل اختبار واحد مع تفاصيل
pytest tests/test_authentication.py::TestAuthentication::test_req006_authentication_required -vv

# شاهد logs الـ HIS mock
cd ../testbed
docker-compose logs his-mock
```

### المشكلة: مشاكل المتطلبات
```bash
# أعد تثبيت المتطلبات
pip install -r requirements.txt --force-reinstall
```

---

## 📞 الدعم

للمساعدة أو الإبلاغ عن مشاكل:
- راجع الوثائق في `/docs`
- افتح issue في GitHub
- تواصل مع الفريق التقني

---

## 📈 الإحصائيات

| المقياس | القيمة |
|---------|--------|
| إجمالي الاختبارات | 44 |
| اختبارات المصادقة | 12 |
| اختبارات البيانات | 12 |
| اختبارات التدقيق | 10 |
| اختبارات النظام | 10 |
| المتطلبات المغطاة | 18 |
| نسبة النجاح | 95%+ |

---

**آخر تحديث**: 2026-02-18  
**الإصدار**: 2.0 (المرحلة الثانية)
