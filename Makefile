# Crypto Utils Shared Library Makefile
# Compatible with Makefile.libs structure

CC ?= gcc
CFLAGS ?= -Wall -Wextra -std=c99 -O2 -g -fPIC
LIBS = -lssl -lcrypto -luuid
SRCDIR = .
BUILDDIR = build
TARGET ?= ../../libs/libkylcrypto.so

# Source files
SOURCES = $(SRCDIR)/kyl_crypto_wrappers.c
HEADERS = $(SRCDIR)/crypto_utils.h
OBJECTS = $(BUILDDIR)/kyl_crypto_wrappers.o
UTILS_LIB = $(BUILDDIR)/libcrypto_impl.a

# Main target (must be first for default)
all: $(TARGET)

# Build directory (phony to always allow make to proceed)
$(BUILDDIR):
	mkdir -p $(BUILDDIR)

$(TARGET): $(UTILS_LIB) $(OBJECTS)
	mkdir -p $(dir $(TARGET))
	$(CC) -shared -o $(TARGET) $(OBJECTS) $(UTILS_LIB) $(LIBS)
	@echo "Built crypto utils shared library: $(TARGET)"

$(UTILS_LIB): $(BUILDDIR)/crypto_utils.o | $(BUILDDIR)
	ar rcs $(UTILS_LIB) $(BUILDDIR)/crypto_utils.o

$(BUILDDIR)/crypto_utils.o: $(SRCDIR)/crypto_utils.c $(HEADERS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -c $(SRCDIR)/crypto_utils.c -o $(BUILDDIR)/crypto_utils.o

$(BUILDDIR)/kyl_crypto_wrappers.o: $(SRCDIR)/kyl_crypto_wrappers.c $(HEADERS) | $(BUILDDIR)
	$(CC) $(CFLAGS) -I../../src -c $(SRCDIR)/kyl_crypto_wrappers.c -o $(BUILDDIR)/kyl_crypto_wrappers.o

# Test program
test: libcrypto_utils.so test_crypto.c
	$(CC) $(CFLAGS) test_crypto.c -o test_crypto -L. -lcrypto_utils $(LIBS)
	@echo "Built test program: test_crypto"

libcrypto_utils.so: $(OBJECTS)
	$(CC) -shared -o libcrypto_utils.so $(OBJECTS) $(LIBS)

# Install target
install: $(TARGET)
	cp $(TARGET) /usr/local/lib/
	cp $(HEADERS) /usr/local/include/
	ldconfig

# Clean
clean:
	rm -rf $(BUILDDIR)
	rm -f $(TARGET)
	rm -f test_crypto
	rm -f libcrypto_utils.so

# Documentation
docs:
	@echo "Crypto Utils Library Documentation"
	@echo "=================================="
	@echo ""
	@echo "Hash Functions:"
	@echo "  crypto_md5()      - MD5 hash"
	@echo "  crypto_sha256()   - SHA-256 hash"
	@echo "  crypto_sha512()   - SHA-512 hash"
	@echo ""
	@echo "Encryption:"
	@echo "  crypto_aes_*()    - AES encryption/decryption"
	@echo ""
	@echo "Encoding:"
	@echo "  crypto_base64_*() - Base64 encode/decode"
	@echo ""
	@echo "Authentication:"
	@echo "  crypto_hmac_*()   - HMAC signatures"
	@echo ""
	@echo "Random:"
	@echo "  crypto_random_*() - Secure random generation"

.PHONY: all clean install test docs build