#!/usr/bin/env sh

# Offline regression tests for ML-DSA-44, ML-DSA-65, and ML-DSA-87 support,
# including key/CSR generation, CSR parsing, directory coexistence, CLI flag
# validation, MTC landmark issuance, and renewal.

# shellcheck shell=sh
# Functions and variables below are called indirectly by the sourced acme.sh.
# shellcheck disable=SC2034,SC2329

TEST_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
PROJECT_ROOT=$(CDPATH='' cd -- "$TEST_DIR/.." && pwd)
ACME_SH="$PROJECT_ROOT/acme.sh"
TEST_TMP=$(mktemp -d "${TMPDIR:-/tmp}/acme-mldsa.XXXXXX") || exit 1

_cleanup() {
  if [ "${KEEP_TEST_TMP:-}" ]; then
    printf 'test files: %s\n' "$TEST_TMP"
  else
    rm -rf "$TEST_TMP"
  fi
}
trap '_cleanup' EXIT HUP INT TERM

_passed=0
_failed=0

_pass() {
  _passed=$((_passed + 1))
  printf 'ok %s - %s\n' "$((_passed + _failed))" "$1"
}

_fail() {
  _failed=$((_failed + 1))
  printf 'not ok %s - %s\n' "$((_passed + _failed))" "$1" >&2
  printf '  %s\n' "$2" >&2
}

_assert_equals() {
  if [ "$2" = "$3" ]; then
    _pass "$1"
  else
    _fail "$1" "expected '$2', got '$3'"
  fi
}

_assert_contains() {
  if printf '%s\n' "$3" | grep -F -- "$2" >/dev/null 2>&1; then
    _pass "$1"
  else
    _fail "$1" "output did not contain '$2'"
  fi
}

_assert_not_contains() {
  if printf '%s\n' "$3" | grep -F -- "$2" >/dev/null 2>&1; then
    _fail "$1" "output unexpectedly contained '$2'"
  else
    _pass "$1"
  fi
}

_assert_file_exists() {
  if [ -f "$2" ]; then
    _pass "$1"
  else
    _fail "$1" "expected file '$2' to exist"
  fi
}

_assert_file_missing() {
  if [ ! -e "$2" ]; then
    _pass "$1"
  else
    _fail "$1" "expected path '$2' not to exist"
  fi
}

# Find an OpenSSL binary with ML-DSA support (3.5+).
REAL_OPENSSL=""
for _cand in "${ACME_OPENSSL_BIN:-}" "$(command -v openssl 2>/dev/null || true)" "/opt/homebrew/bin/openssl" "/usr/local/bin/openssl"; do
  if [ -n "$_cand" ] && [ -x "$_cand" ]; then
    if "$_cand" genpkey -algorithm ML-DSA-44 >/dev/null 2>&1; then
      REAL_OPENSSL="$_cand"
      break
    fi
  fi
done

if [ -z "$REAL_OPENSSL" ]; then
  printf 'SKIP: OpenSSL 3.5+ with ML-DSA support is required to run %s\n' "$0"
  exit 0
fi

# 1. Key classification & normalization helpers
_helpers_out=$(
  LE_CONFIG_HOME="$TEST_TMP/home-helpers"
  CERT_HOME="$TEST_TMP/home-helpers"
  ACME_OPENSSL_BIN="$REAL_OPENSSL"
  export LE_CONFIG_HOME CERT_HOME ACME_OPENSSL_BIN
  set --
  # shellcheck source=/dev/null
  . "$ACME_SH" >/dev/null 2>&1
  for v in mldsa-44 mldsa-65 mldsa-87 ML-DSA-44 ml-dsa-65 MLDSA-87 mldsa44 mldsa65 mldsa87 isMldsa mldsa; do
    _isMldsaKey "$v" && printf "mldsa:%s=1\n" "$v" || printf "mldsa:%s=0\n" "$v"
    _isEccKey "$v" && printf "ecc:%s=1\n" "$v" || printf "ecc:%s=0\n" "$v"
  done
  for v in "" 2048 4096 ec-256 ec-384 isEcc mldsa-99; do
    _isMldsaKey "$v" && printf "mldsa:%s=1\n" "$v" || printf "mldsa:%s=0\n" "$v"
  done
  _isEccKey "ec-256" && printf "ecc:ec-256=1\n" || printf "ecc:ec-256=0\n"
  _isEccKey "isEcc" && printf "ecc:isEcc=1\n" || printf "ecc:isEcc=0\n"
  _isEccKey "2048" && printf "ecc:2048=1\n" || printf "ecc:2048=0\n"
  printf "alg44=%s\n" "$(_getMldsaAlg ML-DSA-44)"
  printf "alg65=%s\n" "$(_getMldsaAlg ml-dsa-65)"
  printf "alg87=%s\n" "$(_getMldsaAlg mldsa87)"
  printf "norm44=%s\n" "$(_normalizeMldsaKeyLength ML-DSA-44)"
  printf "norm65=%s\n" "$(_normalizeMldsaKeyLength ml-dsa-65)"
  printf "norm87=%s\n" "$(_normalizeMldsaKeyLength MLDSA-87)"
)

for _v in mldsa-44 mldsa-65 mldsa-87 ML-DSA-44 ml-dsa-65 MLDSA-87 mldsa44 mldsa65 mldsa87 isMldsa mldsa; do
  _assert_contains "_isMldsaKey accepts $_v" "mldsa:$_v=1" "$_helpers_out"
  _assert_contains "_isEccKey rejects $_v" "ecc:$_v=0" "$_helpers_out"
done
for _v in "" 2048 4096 ec-256 ec-384 isEcc mldsa-99; do
  _assert_contains "_isMldsaKey rejects '$_v'" "mldsa:$_v=0" "$_helpers_out"
done
_assert_contains "_isEccKey still accepts ec-256" "ecc:ec-256=1" "$_helpers_out"
_assert_contains "_isEccKey still accepts isEcc" "ecc:isEcc=1" "$_helpers_out"
_assert_contains "_isEccKey still rejects 2048" "ecc:2048=0" "$_helpers_out"
_assert_contains "_getMldsaAlg maps ML-DSA-44" "alg44=ML-DSA-44" "$_helpers_out"
_assert_contains "_getMldsaAlg maps ML-DSA-65" "alg65=ML-DSA-65" "$_helpers_out"
_assert_contains "_getMldsaAlg maps ML-DSA-87" "alg87=ML-DSA-87" "$_helpers_out"
_assert_contains "_normalizeMldsaKeyLength normalizes 44" "norm44=mldsa-44" "$_helpers_out"
_assert_contains "_normalizeMldsaKeyLength normalizes 65" "norm65=mldsa-65" "$_helpers_out"
_assert_contains "_normalizeMldsaKeyLength normalizes 87" "norm87=mldsa-87" "$_helpers_out"

# 2. Key generation, CSR creation (without -sha256), CSR parsing, PKCS#8 & PKCS#12 for 44/65/87
WRAP_OPENSSL="$TEST_TMP/wrap-openssl.sh"
WRAP_LOG="$TEST_TMP/wrap-openssl.log"
cat >"$WRAP_OPENSSL" <<EOF
#!/usr/bin/env sh
printf '%s\n' "\$*" >>"$WRAP_LOG"
exec "$REAL_OPENSSL" "\$@"
EOF
chmod +x "$WRAP_OPENSSL"

for _pair in "mldsa-44:ML-DSA-44:mldsa-44:2.16.840.1.101.3.4.3.17" \
  "ML-DSA-65:ML-DSA-65:mldsa-65:2.16.840.1.101.3.4.3.18" \
  "ml-dsa-87:ML-DSA-87:mldsa-87:2.16.840.1.101.3.4.3.19"; do
  _input_kl=$(printf '%s' "$_pair" | cut -d : -f 1)
  _ossl_alg=$(printf '%s' "$_pair" | cut -d : -f 2)
  _canon_kl=$(printf '%s' "$_pair" | cut -d : -f 3)
  _oid=$(printf '%s' "$_pair" | cut -d : -f 4)
  _dom="${_canon_kl}.example"
  _home="$TEST_TMP/home-${_canon_kl}"
  mkdir -p "$_home"
  : >"$WRAP_LOG"

  ACME_OPENSSL_BIN="$WRAP_OPENSSL" "$ACME_SH" --config-home "$_home" --cert-home "$_home" --create-domain-key -d "$_dom" -k "$_input_kl" >/dev/null 2>&1
  _assert_equals "create-domain-key succeeds for $_input_kl" "0" "$?"

  _key_path="$_home/${_dom}_mldsa/${_dom}.key"
  _conf_path="$_home/${_dom}_mldsa/${_dom}.conf"
  _csr_path="$_home/${_dom}_mldsa/${_dom}.csr"
  _assert_file_exists "key created in _mldsa dir for $_canon_kl" "$_key_path"
  _pub_hdr=$("$REAL_OPENSSL" pkey -in "$_key_path" -noout -text_pub | head -n 1)
  _assert_equals "generated key matches $_ossl_alg" "$_ossl_alg Public-Key:" "$_pub_hdr"
  _saved_kl=$(grep "^Le_Keylength=" "$_conf_path" | cut -d "'" -f 2)
  _assert_equals "saved Le_Keylength normalized to $_canon_kl" "$_canon_kl" "$_saved_kl"

  : >"$WRAP_LOG"
  ACME_OPENSSL_BIN="$WRAP_OPENSSL" "$ACME_SH" --config-home "$_home" --cert-home "$_home" --create-csr -d "$_dom" -d "www.${_dom}" --mldsa >/dev/null 2>&1
  _assert_equals "create-csr succeeds for $_canon_kl" "0" "$?"
  _assert_file_exists "CSR created in _mldsa dir for $_canon_kl" "$_csr_path"

  _req_args=$(grep "^req -new " "$WRAP_LOG" || true)
  _assert_not_contains "CSR creation omits -sha256 for $_canon_kl" "-sha256" "$_req_args"

  "$REAL_OPENSSL" req -in "$_csr_path" -noout -verify >/dev/null 2>&1
  _assert_equals "CSR self-signature verifies for $_canon_kl" "0" "$?"
  _csr_txt=$("$REAL_OPENSSL" req -in "$_csr_path" -noout -text -config /dev/null)
  _assert_contains "CSR public key algorithm is $_ossl_alg" "Public Key Algorithm: $_ossl_alg" "$_csr_txt"
  _assert_contains "CSR signature algorithm is $_ossl_alg" "Signature Algorithm: $_ossl_alg" "$_csr_txt"

  _show_out=$(ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_home" --cert-home "$_home" --show-csr --csr "$_csr_path" 2>&1)
  _assert_contains "show-csr reports KeyLength=$_canon_kl" "KeyLength=$_canon_kl" "$_show_out"

  # Verify OID fallback in _readKeyLengthFromCSR (e.g. LibreSSL / OpenSSL < 3.5 output).
  _oid_openssl="$TEST_TMP/oid-openssl-${_canon_kl}.sh"
  cat >"$_oid_openssl" <<EOF
#!/usr/bin/env sh
printf 'Certificate Request:\n    Data:\n        Subject Public Key Info:\n            Public Key Algorithm: %s\n' "$_oid"
EOF
  chmod +x "$_oid_openssl"
  _oid_kl=$(
    LE_CONFIG_HOME="$_home"
    CERT_HOME="$_home"
    ACME_OPENSSL_BIN="$_oid_openssl"
    export LE_CONFIG_HOME CERT_HOME ACME_OPENSSL_BIN
    set --
    # shellcheck source=/dev/null
    . "$ACME_SH" >/dev/null 2>&1
    _readKeyLengthFromCSR "$_csr_path"
  )
  _assert_equals "_readKeyLengthFromCSR recognizes OID $_oid as $_canon_kl" "$_canon_kl" "$_oid_kl"

  # Verify to-pkcs8 and to-pkcs12 work with --mldsa.
  "$REAL_OPENSSL" x509 -req -days 7 -in "$_csr_path" -signkey "$_key_path" -out "$_home/${_dom}_mldsa/${_dom}.cer" >/dev/null 2>&1
  cp "$_home/${_dom}_mldsa/${_dom}.cer" "$_home/${_dom}_mldsa/ca.cer"
  ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_home" --cert-home "$_home" --to-pkcs8 -d "$_dom" --mldsa >/dev/null 2>&1
  _assert_equals "to-pkcs8 succeeds for $_canon_kl" "0" "$?"
  _assert_file_exists "pkcs8 file created for $_canon_kl" "$_home/${_dom}_mldsa/${_dom}.pkcs8"

  ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_home" --cert-home "$_home" --to-pkcs12 -d "$_dom" --password "secret" --mldsa >/dev/null 2>&1
  _assert_equals "to-pkcs12 succeeds for $_canon_kl" "0" "$?"
  _assert_file_exists "pfx file created for $_canon_kl" "$_home/${_dom}_mldsa/${_dom}.pfx"
done

# Verify ECC CSR creation STILL uses -sha256.
_ecc_home="$TEST_TMP/home-ecc-check"
mkdir -p "$_ecc_home"
: >"$WRAP_LOG"
ACME_OPENSSL_BIN="$WRAP_OPENSSL" "$ACME_SH" --config-home "$_ecc_home" --cert-home "$_ecc_home" --create-domain-key -d ecc-check.example -k ec-256 >/dev/null 2>&1
ACME_OPENSSL_BIN="$WRAP_OPENSSL" "$ACME_SH" --config-home "$_ecc_home" --cert-home "$_ecc_home" --create-csr -d ecc-check.example --ecc >/dev/null 2>&1
_ecc_req_args=$(grep "^req -new " "$WRAP_LOG" || true)
_assert_contains "ECC CSR creation keeps -sha256" "-sha256" "$_ecc_req_args"

# 3. Failure guards: old OpenSSL cleanup, account key rejection, invalid CLI flags
_old_openssl="$TEST_TMP/old-openssl.sh"
cat >"$_old_openssl" <<'EOF'
#!/usr/bin/env sh
if [ "$1" = "genpkey" ]; then
  echo "unsupported algorithm" >&2
  exit 1
fi
exec openssl "$@"
EOF
chmod +x "$_old_openssl"

_fail_home="$TEST_TMP/home-fail"
mkdir -p "$_fail_home"
_old_out=$(ACME_OPENSSL_BIN="$_old_openssl" "$ACME_SH" --config-home "$_fail_home" --cert-home "$_fail_home" --create-domain-key -d fail.example -k mldsa-44 2>&1)
_old_rc=$?
_assert_equals "genpkey failure exits non-zero" "1" "$_old_rc"
_assert_contains "genpkey failure mentions OpenSSL 3.5" "OpenSSL 3.5" "$_old_out"
_assert_file_missing "genpkey failure cleans up empty key file" "$_fail_home/fail.example_mldsa/fail.example.key"

_ak_out=$(ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_fail_home" --cert-home "$_fail_home" --create-account-key -ak mldsa-44 2>&1)
_ak_rc=$?
_assert_equals "create-account-key rejects ML-DSA" "1" "$_ak_rc"
_assert_contains "create-account-key prints clear ML-DSA error" "not supported for ACME account keys" "$_ak_out"

_flag_out1=$(ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_fail_home" --cert-home "$_fail_home" --renew -d fail.example --ecc --mldsa 2>&1)
_assert_equals "--ecc and --mldsa together rejected" "1" "$?"
_assert_contains "--ecc + --mldsa error message" "can not be used together" "$_flag_out1"

_flag_out2=$(ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_fail_home" --cert-home "$_fail_home" --issue -d fail.example --mldsa --standalone 2>&1)
_assert_equals "--issue --mldsa without ML-DSA -k rejected" "1" "$?"
_assert_contains "--issue --mldsa guidance message" "--keylength mldsa-44" "$_flag_out2"

_flag_out3=$(ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_fail_home" --cert-home "$_fail_home" --create-domain-key -d fail.example --mldsa -k 2048 2>&1)
_assert_equals "--create-domain-key --mldsa -k 2048 rejected" "1" "$?"
_assert_contains "--create-domain-key --mldsa mismatch error" "--keylength mldsa-44" "$_flag_out3"

# 4. Coexistence (RSA + ECC + ML-DSA), auto-detection, list, info, install-cert, remove
_co_home="$TEST_TMP/home-coexist"
mkdir -p "$_co_home"
ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_co_home" --cert-home "$_co_home" --create-domain-key -d dual.example -k 2048 >/dev/null 2>&1
ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_co_home" --cert-home "$_co_home" --create-domain-key -d dual.example -k ec-256 >/dev/null 2>&1
ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_co_home" --cert-home "$_co_home" --create-domain-key -d dual.example -k mldsa-44 >/dev/null 2>&1

_assert_file_exists "RSA key created in dual.example/" "$_co_home/dual.example/dual.example.key"
_assert_file_exists "ECC key created in dual.example_ecc/" "$_co_home/dual.example_ecc/dual.example.key"
_assert_file_exists "ML-DSA key created in dual.example_mldsa/" "$_co_home/dual.example_mldsa/dual.example.key"

# Populate minimal conf metadata for list/install-cert/info checks.
for _entry in "dual.example:2048" "dual.example_ecc:ec-256" "dual.example_mldsa:mldsa-44"; do
  _dir=$(printf '%s' "$_entry" | cut -d : -f 1)
  _kl=$(printf '%s' "$_entry" | cut -d : -f 2)
  cat >"$_co_home/$_dir/dual.example.conf" <<EOF
Le_Domain='dual.example'
Le_Alt='no'
Le_Keylength='$_kl'
Le_API='https://ca.invalid/directory'
Le_CertCreateTimeStr='2026-12-22T00:00:00Z'
Le_NextRenewTimeStr='2026-12-27T00:00:00Z'
EOF
  printf 'CERT-%s\n' "$_kl" >"$_co_home/$_dir/dual.example.cer"
  printf 'FULLCHAIN-%s\n' "$_kl" >"$_co_home/$_dir/fullchain.cer"
  printf 'CA-%s\n' "$_kl" >"$_co_home/$_dir/ca.cer"
done

_list_out=$(ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_co_home" --cert-home "$_co_home" --list --listraw 2>&1)
_assert_contains "list shows RSA cert" 'dual.example|"2048"|' "$_list_out"
_assert_contains "list shows ECC cert" 'dual.example|"ec-256"|' "$_list_out"
_assert_contains "list shows ML-DSA cert" 'dual.example|"mldsa-44"|' "$_list_out"

_info_mldsa=$(ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_co_home" --cert-home "$_co_home" --info -d dual.example --mldsa 2>&1)
_assert_contains "--info --mldsa resolves _mldsa conf" "dual.example_mldsa/dual.example.conf" "$_info_mldsa"
_assert_contains "--info --mldsa prints mldsa-44" "Le_Keylength=mldsa-44" "$_info_mldsa"

_info_k=$(ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_co_home" --cert-home "$_co_home" --info -d dual.example -k mldsa-44 2>&1)
_assert_contains "--info -k mldsa-44 resolves _mldsa conf" "dual.example_mldsa/dual.example.conf" "$_info_k"

_install_dir="$TEST_TMP/installed"
mkdir -p "$_install_dir"
ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_co_home" --cert-home "$_co_home" --install-cert -d dual.example --mldsa \
  --cert-file "$_install_dir/cert.pem" --key-file "$_install_dir/key.pem" --fullchain-file "$_install_dir/fullchain.pem" >/dev/null 2>&1
_assert_equals "--install-cert --mldsa succeeds" "0" "$?"
_assert_equals "installed cert came from ML-DSA dir" "CERT-mldsa-44" "$(cat "$_install_dir/cert.pem")"
_assert_equals "installed fullchain came from ML-DSA dir" "FULLCHAIN-mldsa-44" "$(cat "$_install_dir/fullchain.pem")"

# Auto-detection when only _mldsa exists, and ECC priority when both _ecc and _mldsa exist without RSA.
_auto_home="$TEST_TMP/home-auto"
mkdir -p "$_auto_home/only-mldsa.example_mldsa" "$_auto_home/both.example_ecc" "$_auto_home/both.example_mldsa"
_auto_paths=$(
  LE_CONFIG_HOME="$_auto_home"
  CERT_HOME="$_auto_home"
  ACME_OPENSSL_BIN="$REAL_OPENSSL"
  export LE_CONFIG_HOME CERT_HOME ACME_OPENSSL_BIN
  set --
  # shellcheck source=/dev/null
  . "$ACME_SH" >/dev/null 2>&1
  DOMAIN_PATH=""
  _initpath "only-mldsa.example" ""
  printf "only=%s\n" "$DOMAIN_PATH"
  DOMAIN_PATH=""
  _initpath "both.example" ""
  printf "both_default=%s\n" "$DOMAIN_PATH"
  DOMAIN_PATH=""
  _initpath "both.example" "isMldsa"
  printf "both_mldsa=%s\n" "$DOMAIN_PATH"
)
_assert_contains "auto-detect uses _mldsa when only _mldsa exists" "only=$_auto_home/only-mldsa.example_mldsa" "$_auto_paths"
_assert_contains "default keeps _ecc precedence when both _ecc and _mldsa exist" "both_default=$_auto_home/both.example_ecc" "$_auto_paths"
_assert_contains "explicit isMldsa picks _mldsa when both exist" "both_mldsa=$_auto_home/both.example_mldsa" "$_auto_paths"

ACME_OPENSSL_BIN="$REAL_OPENSSL" "$ACME_SH" --config-home "$_co_home" --cert-home "$_co_home" --remove -d dual.example --mldsa >/dev/null 2>&1
_assert_equals "--remove --mldsa succeeds" "0" "$?"
_assert_file_exists "ML-DSA conf renamed to .removed" "$_co_home/dual.example_mldsa/dual.example.conf.removed"
_assert_file_exists "ECC conf untouched by --remove --mldsa" "$_co_home/dual.example_ecc/dual.example.conf"
_assert_file_exists "RSA conf untouched by --remove --mldsa" "$_co_home/dual.example/dual.example.conf"

# 5. End-to-end offline issuance with --mtc-landmark, --signcsr, alias reuse, strength upgrade, and renewAll
# Generate a local test CA (ECDSA P-256) to sign real X.509 certificates during mocked ACME finalize/download.
# Using an ECDSA CA ensures leaf key algorithm assertions (ML-DSA-44/65/87) cannot be confused with the CA cert.
CA_DIR_TMP="$TEST_TMP/mock-ca"
mkdir -p "$CA_DIR_TMP"
"$REAL_OPENSSL" ecparam -name prime256v1 -genkey -noout -out "$CA_DIR_TMP/ca.key" 2>/dev/null
"$REAL_OPENSSL" req -new -x509 -sha256 -key "$CA_DIR_TMP/ca.key" -subj "/CN=Mock MTC Root CA" -days 30 -out "$CA_DIR_TMP/ca.cer" 2>/dev/null

_e2e_home="$TEST_TMP/home-e2e"
mkdir -p "$_e2e_home"
_e2e_trace="$TEST_TMP/e2e.trace"
: >"$_e2e_trace"

_run_e2e() {
  _re_cmd="$1"
  (
    LE_CONFIG_HOME="$_e2e_home"
    CERT_HOME="$_e2e_home"
    ACME_OPENSSL_BIN="$REAL_OPENSSL"
    ACME_DIRECTORY="https://mtc-ca.invalid/directory"
    export LE_CONFIG_HOME CERT_HOME ACME_OPENSSL_BIN ACME_DIRECTORY
    set --
    # shellcheck source=/dev/null
    . "$ACME_SH" >/dev/null 2>&1

    _initAPI() {
      ACME_NEW_ORDER="https://mtc-ca.invalid/new-order"
      ACME_NEW_ACCOUNT="https://mtc-ca.invalid/new-acct"
      ACME_NEW_NONCE="https://mtc-ca.invalid/new-nonce"
      ACME_RENEWAL_INFO=""
      return 0
    }
    _regAccount() {
      ACCOUNT_URL="https://mtc-ca.invalid/acct/1"
      mkdir -p "$CA_DIR"
      _savecaconf "CA_KEY_HASH" "mock-hash"
      return 0
    }
    __calcAccountKeyHash() {
      printf '%s\n' "mock-hash"
    }
    _on_before_issue() {
      return 0
    }
    _send_signed_request() {
      _sr_url="$1"
      _sr_payload="$2"
      printf 'REQ url=%s h1=%s\n' "$_sr_url" "$_H1" >>"$_e2e_trace"
      case "$_sr_url" in
      "https://mtc-ca.invalid/new-order")
        _sr_dom=$(printf '%s' "$_sr_payload" | sed 's/.*"value": *"\([^"]*\)".*/\1/')
        printf '%s\n' "$_sr_dom" >"$CA_DIR_TMP/last.dom"
        code="201"
        responseHeaders="Location: https://mtc-ca.invalid/order/1"
        response='{"status":"ready","authorizations":["https://mtc-ca.invalid/authz/1"],"finalize":"https://mtc-ca.invalid/finalize/1"}'
        return 0
        ;;
      "https://mtc-ca.invalid/authz/1")
        _sr_dom=$(cat "$CA_DIR_TMP/last.dom")
        code="200"
        responseHeaders=""
        response="{\"identifier\":{\"type\":\"dns\",\"value\":\"$_sr_dom\"},\"status\":\"valid\",\"challenges\":[]}"
        return 0
        ;;
      "https://mtc-ca.invalid/finalize/1")
        _der_b64=$(printf '%s' "$_sr_payload" | sed 's/.*"csr": *"\([^"]*\)".*/\1/')
        _durl_replace_base64 "$_der_b64" | _dbase64 >"$CA_DIR_TMP/last.csr.der"
        rm -f "$CA_DIR_TMP/issued.cer"
        "$REAL_OPENSSL" x509 -req -days 7 -inform DER -in "$CA_DIR_TMP/last.csr.der" -CA "$CA_DIR_TMP/ca.cer" -CAkey "$CA_DIR_TMP/ca.key" -CAcreateserial -out "$CA_DIR_TMP/issued.cer" 2>/dev/null || return 1
        code="200"
        responseHeaders="Location: https://mtc-ca.invalid/order/1"
        response='{"status":"valid","certificate":"https://mtc-ca.invalid/cert/1"}'
        return 0
        ;;
      "https://mtc-ca.invalid/cert/1")
        code="200"
        responseHeaders='Link: <https://mtc-ca.invalid/cert/1/landmark>; rel="acme-optional-alternate"'
        response="$(cat "$CA_DIR_TMP/issued.cer" "$CA_DIR_TMP/ca.cer")"
        return 0
        ;;
      "https://mtc-ca.invalid/cert/1/landmark")
        code="200"
        responseHeaders=""
        response="$(cat "$CA_DIR_TMP/issued.cer")"
        return 0
        ;;
      esac
      code="404"
      response=""
      return 1
    }

    eval "$_re_cmd"
  )
}

# 5a. --issue --mtc-landmark with mldsa-44
_run_e2e 'Le_MTC_Landmark="1"; issue "/tmp" "mtc-44.example" "" "mldsa-44"' >/dev/null 2>&1
_assert_equals "offline MTC issuance succeeds with mldsa-44" "0" "$?"
_assert_file_exists "standalone cert saved in _mldsa dir" "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.cer"
_assert_file_exists "MTC landmark cert saved in _mldsa dir" "$_e2e_home/mtc-44.example_mldsa/mtc-44.example-landmark.cer"
_assert_contains "MTC Accept header sent on cert download" "url=https://mtc-ca.invalid/cert/1 h1=Accept: application/pem-certificate-chain-with-properties" "$(cat "$_e2e_trace")"
_assert_contains "MTC landmark link fetched" "url=https://mtc-ca.invalid/cert/1/landmark h1=Accept: application/pem-certificate-chain-with-properties" "$(cat "$_e2e_trace")"
_issued_pub=$("$REAL_OPENSSL" x509 -in "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.cer" -noout -text | grep "Public Key Algorithm:" | head -n 1)
_assert_contains "issued cert has ML-DSA-44 public key" "ML-DSA-44" "$_issued_pub"
_assert_contains "conf persists Le_Keylength='mldsa-44'" "Le_Keylength='mldsa-44'" "$(cat "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.conf")"
_assert_contains "conf persists Le_MTC_Landmark='1'" "Le_MTC_Landmark='1'" "$(cat "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.conf")"

# Re-issuing with alias ML-DSA-44 keeps the existing key when --force is not changing strength.
_orig_key_hash=$("$REAL_OPENSSL" dgst -sha256 "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.key" | awk '{print $NF}')
_run_e2e 'Le_MTC_Landmark="1"; FORCE="1"; _ACME_IS_RENEW="1"; _initpath "mtc-44.example" "ML-DSA-44"; issue "/tmp" "mtc-44.example" "" "ML-DSA-44"' >/dev/null 2>&1
_assert_equals "alias ML-DSA-44 renewal succeeds" "0" "$?"
_after_key_hash=$("$REAL_OPENSSL" dgst -sha256 "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.key" | awk '{print $NF}')
_assert_equals "alias ML-DSA-44 reuses existing mldsa-44 key" "$_orig_key_hash" "$_after_key_hash"

# Upgrading from mldsa-44 to mldsa-87 with --force regenerates key in same _mldsa dir.
_run_e2e 'Le_MTC_Landmark="1"; FORCE="1"; issue "/tmp" "mtc-44.example" "" "mldsa-87"' >/dev/null 2>&1
_assert_equals "upgrading mldsa-44 to mldsa-87 succeeds" "0" "$?"
_upgraded_pub=$("$REAL_OPENSSL" x509 -in "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.cer" -noout -text | grep "Public Key Algorithm:" | head -n 1)
_assert_contains "upgraded cert has ML-DSA-87 public key" "ML-DSA-87" "$_upgraded_pub"
_assert_contains "upgraded conf saves Le_Keylength='mldsa-87'" "Le_Keylength='mldsa-87'" "$(cat "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.conf")"

# 5b. --signcsr --mtc-landmark with externally generated ML-DSA-65 CSR
_ext_dir="$TEST_TMP/ext-csr"
mkdir -p "$_ext_dir"
"$REAL_OPENSSL" genpkey -algorithm ML-DSA-65 -out "$_ext_dir/ext.key" 2>/dev/null
cat >"$_ext_dir/ext.cnf" <<'EOF'
[ req_distinguished_name ]
[ req ]
distinguished_name = req_distinguished_name
req_extensions = v3_req
[ v3_req ]
subjectAltName=DNS:signcsr-65.example
EOF
"$REAL_OPENSSL" req -new -key "$_ext_dir/ext.key" -subj "/CN=signcsr-65.example" -config "$_ext_dir/ext.cnf" -out "$_ext_dir/ext.csr" 2>/dev/null

_run_e2e "Le_MTC_Landmark='1'; signcsr '$_ext_dir/ext.csr' '/tmp'" >/dev/null 2>&1
_assert_equals "signcsr with external ML-DSA-65 CSR succeeds" "0" "$?"
_assert_file_exists "signcsr cert placed in _mldsa dir" "$_e2e_home/signcsr-65.example_mldsa/signcsr-65.example.cer"
_assert_file_exists "signcsr landmark cert placed in _mldsa dir" "$_e2e_home/signcsr-65.example_mldsa/signcsr-65.example-landmark.cer"
_signcsr_pub=$("$REAL_OPENSSL" x509 -in "$_e2e_home/signcsr-65.example_mldsa/signcsr-65.example.cer" -noout -text | grep "Public Key Algorithm:" | head -n 1)
_assert_contains "signcsr cert has ML-DSA-65 public key" "ML-DSA-65" "$_signcsr_pub"
_assert_contains "signcsr conf saves Le_Keylength='mldsa-65'" "Le_Keylength='mldsa-65'" "$(cat "$_e2e_home/signcsr-65.example_mldsa/signcsr-65.example.conf")"

# 5c. renewAll across coexisting ECC and ML-DSA certs for the same domain
_run_e2e 'issue "/tmp" "mtc-44.example" "" "ec-256"' >/dev/null 2>&1
_assert_equals "coexisting ECC issuance for same domain succeeds" "0" "$?"

rm -f "$_e2e_home/mtc-44.example_mldsa/mtc-44.example-landmark.cer"
_run_e2e 'FORCE="1"; renewAll' >/dev/null 2>&1
_assert_equals "renewAll succeeds across ECC and ML-DSA certs" "0" "$?"
_assert_file_exists "renewAll re-downloaded MTC landmark cert for ML-DSA cert" "$_e2e_home/mtc-44.example_mldsa/mtc-44.example-landmark.cer"
_renew_ecc_pub=$("$REAL_OPENSSL" x509 -in "$_e2e_home/mtc-44.example_ecc/mtc-44.example.cer" -noout -text | grep "Public Key Algorithm:" | head -n 1)
_renew_mldsa_pub=$("$REAL_OPENSSL" x509 -in "$_e2e_home/mtc-44.example_mldsa/mtc-44.example.cer" -noout -text | grep "Public Key Algorithm:" | head -n 1)
_assert_contains "renewAll preserved ECC key type in _ecc dir" "id-ecPublicKey" "$_renew_ecc_pub"
_assert_contains "renewAll preserved ML-DSA-87 key type in _mldsa dir" "ML-DSA-87" "$_renew_mldsa_pub"

printf '# %s passed, %s failed\n' "$_passed" "$_failed"
[ "$_failed" -eq 0 ]
