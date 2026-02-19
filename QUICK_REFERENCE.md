# دليل مرجعي سريع
## Quick Reference Guide

**آخر تحديث**: 19 فبراير 2026

---

## 📊 الحالة الحالية

| المقياس | القيمة |
|---------|--------|
| **المتطلبات المكتملة** | 18/58 (31%) |
| **الاختبارات الناجحة** | 7/7 (100%) |
| **أسطر الكود** | 13,927 |
| **التوثيق** | 5 ملفات |

---

## 🚀 تشغيل سريع

### 1. تشغيل النظام

```bash
cd ~/cloud-compliance-automation/testbed
docker-compose up -d
docker-compose ps
```

### 2. تشغيل الاختبارات

```bash
cd ~/cloud-compliance-automation/collector
export CLIENT_CERT="../testbed/certs/client-cert.pem"
export CLIENT_KEY="../testbed/certs/client-key.pem"
export CA_CERT="../testbed/certs/ca.pem"
pytest tests/test_encryption.py -v
```

### 3. اختبار يدوي

```bash
cd ~/cloud-compliance-automation/testbed
./phi_test.sh
```

---

## 📚 الملفات المهمة

### للدكتور منصور
- `DR_MANSOUR_PRESENTATION.md` - عرض تقديمي شامل

### للجنة
- `COMMITTEE_DEMO_GUIDE.md` - دليل إثبات الاختبارات

### التقرير الكامل
- `ACHIEVEMENT_REPORT.md` - تقرير الإنجاز الشامل

### التوثيق التقني
- `collector/ENCRYPTION_TESTS_GUIDE.md` - دليل اختبارات التشفير
- `collector/RUN_TESTS_GUIDE.md` - دليل تشغيل الاختبارات

---

## 🔑 الأوامر الأساسية

### Docker

```bash
# تشغيل
docker-compose up -d

# إيقاف
docker-compose down

# إعادة بناء
docker-compose up -d --build

# عرض الحالة
docker-compose ps

# عرض اللوقز
docker-compose logs -f his-mock
```

### Pytest

```bash
# جميع الاختبارات
pytest tests/test_encryption.py -v

# اختبار محدد
pytest tests/test_encryption.py::TestEncryptionAtRest::test_phi_creation_returns_encrypted_fields -v

# مع تقرير HTML
pytest tests/test_encryption.py --html=report.html --self-contained-html

# مع تفاصيل
pytest tests/test_encryption.py -v -s
```

### Git

```bash
# حالة
git status

# إضافة
git add .

# commit
git commit -m "message"

# push
git push origin main

# pull
git pull origin main
```

---

## 🎯 المتطلبات المكتملة (18)

### Authentication & Authorization (6)
- REQ-001: RBAC
- REQ-002: Password Policy
- REQ-032: MFA
- REQ-040: ABAC
- REQ-041: Least Privilege
- REQ-042: Separation of Duties

### Data Protection (4)
- REQ-005: Data Integrity
- **REQ-007: Encryption at Rest** ⭐
- REQ-010: Soft Delete
- REQ-011: Versioning

### Audit & Logging (4)
- REQ-006: Audit Logging
- REQ-028: Break-glass Access
- REQ-045: Audit Retention
- REQ-048: Audit Trail

### Network Security (4)
- REQ-030: Session Timeout
- **REQ-031: TLS/SSL** ⭐
- REQ-036: IP Filtering
- REQ-038: Mutual TLS

---

## 📈 الخطة القادمة

### الأسبوع 1-2 (10 متطلبات)
- REQ-003: Account Lockout
- REQ-004: Password History
- **REQ-008: Encryption in Transit**
- **REQ-009: Key Management**
- REQ-012: Data Backup
- REQ-013: Disaster Recovery
- REQ-014: Data Retention
- REQ-015: Data Disposal
- REQ-016: Data Classification
- REQ-017: Data Masking

**الهدف**: 48% coverage (28/58)

---

## 🔧 استكشاف الأخطاء

### المشكلة: الاختبارات تفشل

```bash
# تحقق من الشهادات
ls -la ../testbed/certs/

# تحقق من المتغيرات
echo $CLIENT_CERT
echo $CLIENT_KEY
echo $CA_CERT

# أعد تعيين المتغيرات
export CLIENT_CERT="../testbed/certs/client-cert.pem"
export CLIENT_KEY="../testbed/certs/client-key.pem"
export CA_CERT="../testbed/certs/ca.pem"
```

### المشكلة: Docker لا يعمل

```bash
# أعد تشغيل
docker-compose down
docker-compose up -d --build

# تحقق من اللوقز
docker-compose logs -f his-mock
```

### المشكلة: الشهادات منتهية

```bash
cd ~/cloud-compliance-automation/testbed
./generate-certs.sh
docker-compose restart
```

---

## 📞 جهات الاتصال

- **الباحث**: شهد
- **المشرف**: د. منصور
- **GitHub**: https://github.com/ShahadSM-25/cloud-compliance-automation

---

## 📝 ملاحظات مهمة

1. ✅ المسار المحلي: `/home/shahad/cloud-compliance-automation/`
2. ✅ المسار في Sandbox: `/home/ubuntu/cloud-compliance-automation/`
3. ✅ الشهادات في: `testbed/certs/`
4. ✅ المتغيرات مطلوبة لتشغيل الاختبارات
5. ✅ Docker يجب أن يكون مشغلاً قبل الاختبارات

---

**تم إعداد هذا الدليل بتاريخ**: 19 فبراير 2026
