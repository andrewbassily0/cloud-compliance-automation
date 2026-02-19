#!/bin/bash

# سكريبت إنشاء شهادات TLS للتطوير
# REQ-007: Encryption (TLS/HTTPS)
# REQ-031: Node Authentication (mutual TLS)

set -e

echo "========================================="
echo "إنشاء شهادات TLS للتطوير"
echo "========================================="

# إنشاء مجلد للشهادات
mkdir -p certs
cd certs

# 1. إنشاء CA (Certificate Authority)
echo ""
echo "1. إنشاء Certificate Authority (CA)..."
openssl genrsa -out ca-key.pem 4096

openssl req -new -x509 -days 365 -key ca-key.pem -sha256 -out ca.pem \
  -subj "/C=SA/ST=Riyadh/L=Riyadh/O=SeHE/OU=Development/CN=SeHE-CA"

echo "✓ CA certificate created"

# 2. إنشاء شهادة للـ Server (nginx)
echo ""
echo "2. إنشاء Server certificate (nginx)..."
openssl genrsa -out server-key.pem 4096

openssl req -new -key server-key.pem -out server.csr \
  -subj "/C=SA/ST=Riyadh/L=Riyadh/O=SeHE/OU=HIS/CN=localhost"

# إنشاء ملف extensions
cat > server-extfile.cnf <<EOF
subjectAltName = DNS:localhost,DNS:his-mock,IP:127.0.0.1
extendedKeyUsage = serverAuth
EOF

openssl x509 -req -days 365 -sha256 \
  -in server.csr \
  -CA ca.pem \
  -CAkey ca-key.pem \
  -CAcreateserial \
  -out server-cert.pem \
  -extfile server-extfile.cnf

echo "✓ Server certificate created"

# 3. إنشاء شهادة للـ Client (his-mock للاتصال بـ postgres)
echo ""
echo "3. إنشاء Client certificate..."
openssl genrsa -out client-key.pem 4096

openssl req -new -key client-key.pem -out client.csr \
  -subj "/C=SA/ST=Riyadh/L=Riyadh/O=SeHE/OU=HIS/CN=his-mock-client"

# إنشاء ملف extensions للـ client
cat > client-extfile.cnf <<EOF
extendedKeyUsage = clientAuth
EOF

openssl x509 -req -days 365 -sha256 \
  -in client.csr \
  -CA ca.pem \
  -CAkey ca-key.pem \
  -CAcreateserial \
  -out client-cert.pem \
  -extfile client-extfile.cnf

echo "✓ Client certificate created"

# 4. تنظيف الملفات المؤقتة
rm -f server.csr client.csr server-extfile.cnf client-extfile.cnf

# 5. تعيين الصلاحيات
chmod 600 *-key.pem
chmod 644 *.pem

echo ""
echo "========================================="
echo "✓ جميع الشهادات تم إنشاؤها بنجاح!"
echo "========================================="
echo ""
echo "الملفات المنشأة:"
ls -lh

echo ""
echo "الشهادات الموجودة:"
echo "  - ca.pem: Certificate Authority"
echo "  - server-cert.pem + server-key.pem: شهادة الخادم (nginx)"
echo "  - client-cert.pem + client-key.pem: شهادة العميل (his-mock)"
echo ""
echo "الخطوة التالية: تحديث nginx لاستخدام HTTPS"
