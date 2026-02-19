# دليل تشغيل الاختبارات - Collector

## 🎯 الهدف

تشغيل **44 اختبارًا** للتحقق من امتثال HIS mock لسياسات SeHE الفنية.

---

## ✅ المتطلبات الأساسية

### 1. تشغيل HIS mock

يجب أن يكون HIS mock شغالاً على `http://localhost:8080`:

```bash
# في terminal منفصل
cd ~/cloud-compliance-automation/testbed
docker-compose up -d

# تحقق من الحالة
docker-compose ps

# يجب أن ترى:
# testbed_his-mock_1    Up    8000/tcp
# testbed_nginx_1       Up    80/tcp, 8080/tcp
# testbed_postgres_1    Up    5432/tcp
```

### 2. اختبار الاتصال

```bash
curl http://localhost:8080/health
# يجب أن يرجع: {"status":"ok","ts":"..."}
```

---

## 🚀 تشغيل الاختبارات

### الطريقة 1: السكريبت التلقائي (موصى به)

```bash
cd ~/cloud-compliance-automation/collector
./run_tests.sh
```

**المخرجات**:
- ✅ تقرير HTML: `reports/test_report.html`
- ✅ تقرير JSON: `reports/test_report.json`
- ✅ ملخص في الطرفية

---

### الطريقة 2: pytest مباشرة

```bash
cd ~/cloud-compliance-automation/collector

# إنشاء virtual environment
python3 -m venv venv
source venv/bin/activate

# تثبيت المتطلبات
pip install -r requirements.txt

# تشغيل جميع الاختبارات
pytest tests/ -v

# تشغيل مع تقارير
pytest tests/ -v \
    --html=reports/test_report.html \
    --self-contained-html \
    --json-report \
    --json-report-file=reports/test_report.json
```

---

## 📊 تشغيل اختبارات محددة

### حسب المجال:

```bash
# اختبارات المصادقة (12 اختبار)
pytest tests/test_authentication.py -v

# اختبارات البيانات (12 اختبار)
pytest tests/test_data_management.py -v

# اختبارات التدقيق (10 اختبارات)
pytest tests/test_audit.py -v

# اختبارات النظام (10 اختبارات)
pytest tests/test_system.py -v
```

### حسب المتطلب:

```bash
# REQ-006: Authentication
pytest tests/test_authentication.py::TestAuthentication::test_req006_authentication_required -v

# REQ-005: Data Integrity
pytest tests/test_data_management.py::TestDataIntegrity::test_req005_data_integrity_hash -v

# REQ-045: Audit Logging
pytest tests/test_audit.py::TestAuditLogging::test_req045_record_all_activity -v
```

### حسب Marker:

```bash
# جميع اختبارات المصادقة
pytest -m auth -v

# جميع اختبارات البيانات
pytest -m data -v

# جميع اختبارات التدقيق
pytest -m audit -v

# جميع اختبارات النظام
pytest -m system -v
```

---

## 📈 فهم النتائج

### نتيجة ناجحة:

```
test_authentication.py::TestAuthentication::test_req006_authentication_required PASSED [100%]

========================================
Test Summary
========================================
Total Tests:   44
Passed:        42 (✓)
Failed:        2 (✗)
Skipped:       0

Success Rate:  95.5%
```

### نتيجة فاشلة:

```
test_authentication.py::TestAuthentication::test_req032_mfa_for_remote_access FAILED

AssertionError: Should require MFA for remote access
```

---

## 🔍 استكشاف الأخطاء

### المشكلة 1: HIS mock غير متاح

```bash
# الخطأ:
# requests.exceptions.ConnectionError: Failed to establish connection

# الحل:
cd ~/cloud-compliance-automation/testbed
docker-compose ps
# إذا كان his-mock متوقف:
docker-compose restart his-mock
# انتظر 5 ثواني
sleep 5
curl http://localhost:8080/health
```

### المشكلة 2: فشل الاختبارات

```bash
# شغل اختبار واحد مع تفاصيل كاملة
pytest tests/test_authentication.py::TestAuthentication::test_req006_authentication_required -vv

# شاهد logs الـ HIS mock
cd ~/cloud-compliance-automation/testbed
docker-compose logs his-mock --tail=50
```

### المشكلة 3: مشاكل المتطلبات

```bash
# أعد إنشاء virtual environment
rm -rf venv
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

---

## 📊 التقارير

### 1. HTML Report

**الموقع**: `reports/test_report.html`

**المحتوى**:
- ✅ ملخص تفاعلي
- ✅ تفاصيل كل اختبار
- ✅ رسائل الأخطاء
- ✅ وقت التنفيذ

**الفتح**:
```bash
# في Linux
xdg-open reports/test_report.html

# في Mac
open reports/test_report.html

# في Windows
start reports/test_report.html
```

### 2. JSON Report

**الموقع**: `reports/test_report.json`

**الاستخدام**:
```bash
# عرض الملخص
cat reports/test_report.json | jq '.summary'

# عرض الاختبارات الفاشلة
cat reports/test_report.json | jq '.tests[] | select(.outcome == "failed")'

# عدد الاختبارات الناجحة
cat reports/test_report.json | jq '.summary.passed'
```

---

## 🎯 النتائج المتوقعة

### المرحلة الأولى (الحالية):

| المقياس | القيمة المتوقعة |
|---------|-----------------|
| إجمالي الاختبارات | 44 |
| الاختبارات الناجحة | 40-42 |
| نسبة النجاح | 91-95% |
| المتطلبات المغطاة | 18 |

### الاختبارات المتوقع فشلها:

1. **REQ-032: MFA للوصول عن بعد**
   - السبب: مشكلة في كشف IP الخارجي
   - الحل: يعمل في production مع load balancer حقيقي

2. **REQ-057/050: حماية سجلات التدقيق**
   - السبب: تحتاج تنفيذ إضافي
   - الحل: المرحلة الثالثة

---

## 📝 ملاحظات مهمة

### 1. البيانات التجريبية

الاختبارات تستخدم بيانات تجريبية:
- **Users**: doctor1, nurse1, admin1
- **Passwords**: doctorpass, nursepass, adminpass
- **Certificates**: mock-cert-123, mock-cert-456, mock-cert-789

### 2. تنظيف البيانات

بعد كل اختبار، يُنصح بإعادة تشغيل HIS mock:
```bash
cd ~/cloud-compliance-automation/testbed
docker-compose restart his-mock
```

### 3. الأداء

- كل اختبار يأخذ ~0.1-0.5 ثانية
- إجمالي وقت التشغيل: ~10-20 ثانية
- يمكن تشغيل الاختبارات بالتوازي:
  ```bash
  pytest tests/ -n 4  # 4 workers
  ```

---

## 🎓 أمثلة عملية

### مثال 1: اختبار المصادقة فقط

```bash
cd ~/cloud-compliance-automation/collector
source venv/bin/activate
pytest tests/test_authentication.py -v
```

**النتيجة المتوقعة**:
```
test_req006_authentication_required PASSED
test_req036_certificate_required PASSED
test_req036_certificate_authentication PASSED
test_req032_mfa_for_remote_access FAILED  # متوقع
test_req030_session_timeout PASSED
test_req002_automatic_logoff PASSED
test_req028_breakglass_access PASSED
test_req029_breakglass_audit PASSED
test_req001_rbac_enforcement PASSED
test_req041_abac_for_sensitive_data PASSED
test_req042_user_role_assignment PASSED

11/12 passed (91.7%)
```

### مثال 2: اختبار متطلب واحد

```bash
pytest tests/test_data_management.py::TestDataIntegrity::test_req005_data_integrity_hash -vv
```

**النتيجة المتوقعة**:
```
test_req005_data_integrity_hash PASSED

Assertions:
✓ PHI created successfully
✓ Hash present in response
✓ Hash length = 64 (SHA-256)
✓ Hash not empty
```

### مثال 3: تشغيل سريع بدون تقارير

```bash
pytest tests/ --tb=short -q
```

**النتيجة المتوقعة**:
```
............................................  [100%]
42 passed, 2 failed in 15.23s
```

---

## 📞 الدعم

إذا واجهت مشاكل:

1. **تحقق من logs**:
   ```bash
   cd ~/cloud-compliance-automation/testbed
   docker-compose logs his-mock
   ```

2. **أعد تشغيل HIS mock**:
   ```bash
   docker-compose restart his-mock
   ```

3. **تحقق من البورت**:
   ```bash
   netstat -tuln | grep 8080
   ```

4. **اختبر يدويًا**:
   ```bash
   curl http://localhost:8080/health
   ```

---

## ✅ قائمة التحقق

قبل تشغيل الاختبارات:

- [ ] HIS mock شغال (`docker-compose ps`)
- [ ] البورت 8080 متاح (`curl http://localhost:8080/health`)
- [ ] Virtual environment مفعّل (`source venv/bin/activate`)
- [ ] المتطلبات مثبتة (`pip list | grep pytest`)
- [ ] مجلد reports موجود (`mkdir -p reports`)

---

**آخر تحديث**: 2026-02-18  
**الإصدار**: 2.0 (المرحلة الثانية)
