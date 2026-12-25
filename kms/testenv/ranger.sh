#!/usr/bin/env bash
# A real Ranger KMS to test against: Ranger Admin and Ranger KMS from Apache's
# release archives, PostgreSQL for both, and an MIT KDC. Kerberos over TLS, and
# policies decided by Ranger.
#
#   ranger.sh up <dir>     # a new directory: writes ca.pem, krb5.conf and keytabs
#   ranger.sh grant <dir> <key> <user>=generateeek,decrypteek...   # a key and who may use it
#   ranger.sh rollover <key> | audit | pause | resume
#   ranger.sh down | purge     # purge drops the download too
#
# About 3 GB of memory and 2 GB of disk; the first start downloads 650 MB.
# shellcheck disable=SC2016 # the scripts given to a container expand there
set -euo pipefail

VERSION=2.9.0
ADMIN_SHA=7ce86fc94f95901057a7713dff5460600c1c99845ea07465e362cee7c6c69377d6fca2fc607500ac0b76caf541b564fbaf679c2732f08af4d05ef4e50d115d82
KMS_SHA=f23354059cf71a8756d47df48ecadb23881671cfc6f9ff33c962252b251447a6928ec328485898bdebb12ce7a0eda4c81e36c9ebfe1070fe5270422d698805ae
JDBC=https://repo1.maven.org/maven2/org/postgresql/postgresql/42.7.7/postgresql-42.7.7.jar
BASE=apache/ranger-base:20260123-2-8 # what Ranger 2.9.0's own compose files run on
PG=postgres:17-alpine
N=artio-ranger-test
REALM=RANGER.TEST
KMS_PORT=${KMS_PORT:-18596}
KDC_PORT=${KDC_PORT:-18597}
PW=Test-only-pw-1 # everything here is thrown away

say() { printf '== %s\n' "$*"; }
die() { echo "FAIL $*" >&2; exit 1; }

down() {
  docker rm -f -v "$N-kms" "$N-admin" "$N-kdc" "$N-db" >/dev/null 2>&1 || true
  docker volume rm "$N-opt" "$N-keytabs" >/dev/null 2>&1 || true
  docker network rm "$N" >/dev/null 2>&1 || true
}

run() { # run <name> <docker args>... <image> <command>...: detached, on the test network, as <name>.ranger.test
  local name=$1; shift
  docker run -d --name "$N-$name" --hostname "$name.ranger.test" --network "$N" --network-alias "$name.ranger.test" "$@"
}

kadmin() { docker exec "$N-kdc" kadmin.local -r "$REALM" -q "$1" >/dev/null 2>&1; }
principal() { # principal <file> <principal>
  kadmin "addprinc -randkey $2"
  kadmin "ktadd -k /keytabs/$1.keytab $2"
}

admin() { # admin <user> <path> <body>: a request to Ranger Admin
  docker exec -i "$N-admin" curl -sS --fail-with-body -u "$1:$PW" -H 'content-type: application/json' -d "$3" "http://localhost:6080/service/$2" || die "Ranger Admin: $2"
}
account() { # account <dir> <name>: known to Ranger and to the KDC, with a keytab in <dir>
  [ ! -e "$1/$2.keytab" ] || return 0
  admin admin xusers/secure/users "{\"name\":\"$2\",\"firstName\":\"$2\",\"password\":\"$PW\",\"userRoleList\":[\"ROLE_USER\"]}" >/dev/null
  principal "$2" "$2"
  docker exec "$N-kdc" cat "/keytabs/$2.keytab" > "$1/$2.keytab"
  chmod 0400 "$1/$2.keytab"
}
policy() { # policy <dir> <key or pattern> <user=access,access>...
  local dir=$1 key=$2 items="" g a; shift 2
  for g in "$@"; do
    account "$dir" "${g%%=*}"
    a=$(tr ',' '\n' <<<"${g#*=}" | sed 's/.*/{"type":"&","isAllowed":true}/' | paste -sd, -)
    items="$items${items:+,}{\"users\":[\"${g%%=*}\"],\"accesses\":[$a]}"
  done
  admin keyadmin public/v2/api/policy "{\"service\":\"kms_test\",\"name\":\"$key\",\"isEnabled\":true,\"isAuditEnabled\":true,
    \"resources\":{\"keyname\":{\"values\":[\"$key\"]}},\"policyItems\":[$items]}" >/dev/null
}
grant() { # grant <dir> <key> <user=access,access>...: a 256-bit key and its policy, once
  [ ! -e "$1/$2.granted" ] || return 0
  policy "$@"
  keyadmin keys "{\"name\":\"$2\",\"cipher\":\"AES/CTR/NoPadding\",\"length\":256}"
  touch "$1/$2.granted"
}

up() {
  local out=$1
  mkdir "$out" || die "$out has to be a new directory"
  down
  docker network create "$N" >/dev/null
  docker volume create "$N-opt" >/dev/null
  docker volume create "$N-keytabs" >/dev/null

  say "Ranger $VERSION, from downloads.apache.org"
  docker run --rm -u 0 -v "$N-dist:/dist" -v "$N-opt:/opt/ranger" "$BASE" -c "set -e; cd /dist
    get() { # get <service> <sha512>: from the volume that outlives \`down\`, or Apache
      f=ranger-$VERSION-\$1.tar.gz
      echo \"\$2  \$f\" | sha512sum -c --status 2>/dev/null || {
        curl -fsSL --retry 3 -o \$f https://downloads.apache.org/ranger/$VERSION/services/\$1/\$f ||
          curl -fsSL --retry 3 -o \$f https://archive.apache.org/dist/ranger/$VERSION/services/\$1/\$f
        echo \"\$2  \$f\" | sha512sum -c --quiet; }
      tar xzf \$f -C /opt/ranger; mv /opt/ranger/ranger-$VERSION-\$1 /opt/ranger/\$1; }
    get admin $ADMIN_SHA; get kms $KMS_SHA
    curl -fsSL --retry 3 -o /opt/ranger/postgresql.jar $JDBC" || die "fetching Ranger"

  say "PostgreSQL and the KDC"
  run db -e POSTGRES_PASSWORD="$PW" "$PG" >/dev/null
  for _ in $(seq 1 60); do docker exec "$N-db" pg_isready -h 127.0.0.1 -U postgres -q 2>/dev/null && break; sleep 1; done
  for d in ranger rangerkms; do
    docker exec "$N-db" psql -q -U postgres -c "CREATE USER $d PASSWORD '$PW'" -c "CREATE DATABASE $d OWNER $d"
  done
  run kdc -p "127.0.0.1:$KDC_PORT:88/tcp" -v "$N-keytabs:/keytabs" alpine:3 sh -c "apk add -q krb5-server krb5 &&
    printf '[libdefaults]\n default_realm = $REALM\n dns_lookup_kdc = false\n[realms]\n $REALM = {\n  kdc = kdc.ranger.test\n }\n[domain_realm]\n .ranger.test = $REALM\n localhost = $REALM\n' > /keytabs/krb5.conf &&
    cp /keytabs/krb5.conf /etc/krb5.conf &&
    kdb5_util create -s -r $REALM -P $PW && touch /ready && exec krb5kdc -n" >/dev/null
  for _ in $(seq 1 60); do docker exec "$N-kdc" test -e /ready 2>/dev/null && break; sleep 1; done
  principal admin HTTP/admin.ranger.test; principal admin rangeradmin/admin.ranger.test; principal admin rangerlookup/admin.ranger.test
  # Reached from this machine as localhost, which is the name the client checks.
  principal kms HTTP/localhost; principal kms HTTP/127.0.0.1; principal kms rangerkms/kms.ranger.test
  principal keyadmin keyadmin
  docker exec "$N-kdc" chmod 0444 /keytabs/admin.keytab /keytabs/kms.keytab /keytabs/keyadmin.keytab

  say "a certificate for the KMS"
  openssl req -x509 -newkey rsa:2048 -nodes -days 2 -subj /CN=artio-test-ca -keyout "$out/ca.key" -out "$out/ca.pem" 2>/dev/null
  openssl req -newkey rsa:2048 -nodes -subj /CN=localhost -keyout "$out/kms.key" -out "$out/kms.csr" 2>/dev/null
  printf 'subjectAltName=DNS:localhost,DNS:kms.ranger.test\n' > "$out/san"
  openssl x509 -req -in "$out/kms.csr" -CA "$out/ca.pem" -CAkey "$out/ca.key" -CAcreateserial -days 2 -extfile "$out/san" -out "$out/kms.pem" 2>/dev/null
  openssl pkcs12 -export -inkey "$out/kms.key" -in "$out/kms.pem" -name rangerkms -passout "pass:$PW" -out "$out/kms.p12"
  for f in kms.p12 ca.pem; do
    docker run --rm -i -v "$N-keytabs:/k" alpine:3 sh -c "cat > /k/$f && chmod 0444 /k/$f" < "$out/$f"
  done

  local set='set_prop() { sed -i "s|^$2=.*|$2=$3|" "$1"; grep -q "^$2=" "$1" || echo "$2=$3" >> "$1"; }'
  say "Ranger Admin"
  run admin -u 0 -v "$N-opt:/opt/ranger" -v "$N-keytabs:/etc/keytabs:ro" "$BASE" -c "$set
    export PATH=\$JAVA_HOME/bin:\$PATH; cp /etc/keytabs/krb5.conf /etc/krb5.conf; mkdir -p /usr/share/java /var/log/ranger /var/run/ranger
    cp /opt/ranger/postgresql.jar /usr/share/java/; cd /opt/ranger/admin; f=install.properties
    for kv in DB_FLAVOR=POSTGRES SQL_CONNECTOR_JAR=/usr/share/java/postgresql.jar db_root_user=postgres db_root_password=$PW \
      db_host=db.ranger.test db_name=ranger db_user=ranger db_password=$PW rangerAdmin_password=$PW rangerTagsync_password=$PW \
      rangerUsersync_password=$PW keyadmin_password=$PW audit_store= audit_solr_urls= policymgr_external_url=http://admin.ranger.test:6080 \
      hadoop_conf= RANGER_ADMIN_LOG_DIR=/var/log/ranger RANGER_PID_DIR_PATH=/var/run/ranger \
      spnego_principal=HTTP/admin.ranger.test@$REALM spnego_keytab=/etc/keytabs/admin.keytab \
      admin_principal=rangeradmin/admin.ranger.test@$REALM admin_keytab=/etc/keytabs/admin.keytab \
      lookup_principal=rangerlookup/admin.ranger.test@$REALM lookup_keytab=/etc/keytabs/admin.keytab; do
      set_prop \$f \${kv%%=*} \"\${kv#*=}\"; done
    ./setup.sh && printf '<configuration><property><name>hadoop.security.authentication</name><value>kerberos</value></property></configuration>' > conf/core-site.xml &&
    ./ews/ranger-admin-services.sh start; tail -F /var/log/ranger/*.log" >/dev/null
  for _ in $(seq 1 120); do docker exec "$N-admin" curl -sf -u "keyadmin:$PW" http://localhost:6080/service/public/v2/api/service >/dev/null 2>&1 && break; sleep 3; done
  # The accounts the KMS service's default policies name, and Keyring's three.
  for u in hive hdfs hbase om ranger rangeradmin rangerlookup; do
    admin admin xusers/secure/users "{\"name\":\"$u\",\"firstName\":\"$u\",\"password\":\"$PW\",\"userRoleList\":[\"ROLE_USER\"]}" >/dev/null
  done
  admin keyadmin public/v2/api/service "{\"name\":\"kms_test\",\"type\":\"kms\",\"isEnabled\":true,\"configs\":{
    \"username\":\"keyadmin\",\"password\":\"$PW\",\"provider\":\"kms://https@kms.ranger.test:9393/kms\",
    \"policy.download.auth.users\":\"rangerkms\"}}" >/dev/null

  policy "$out" 'conformance-*' conformance-user=generateeek,decrypteek
  account "$out" conformance-denied

  say "Ranger KMS, over TLS and Kerberos"
  run kms -p "127.0.0.1:$KMS_PORT:9393" -u 0 -v "$N-opt:/opt/ranger" -v "$N-keytabs:/etc/keytabs:ro" \
    -e "PW=$PW" -e "REALM=$REALM" "$BASE" -c '
set_prop() { sed -i "s|^$2=.*|$2=$3|" "$1"; grep -q "^$2=" "$1" || echo "$2=$3" >> "$1"; }
export PATH=$JAVA_HOME/bin:$PATH; cp /etc/keytabs/krb5.conf /etc/krb5.conf; mkdir -p /usr/share/java /var/log/ranger/kms /var/log/ranger/audit /var/run/ranger_kms /etc/ranger
cp /opt/ranger/postgresql.jar /usr/share/java/; cd /opt/ranger/kms; f=install.properties
for kv in DB_FLAVOR=POSTGRES SQL_CONNECTOR_JAR=/usr/share/java/postgresql.jar db_root_user=postgres db_root_password=$PW \
 db_host=db.ranger.test db_name=rangerkms db_user=rangerkms db_password=$PW KMS_MASTER_KEY_PASSWD=$PW COMPONENT_INSTALL_DIR_NAME=/opt/ranger/kms \
 ranger_kms_http_enabled=false ranger_kms_https_keystore_file=/etc/keytabs/kms.p12 ranger_kms_https_keystore_password=$PW \
 kms_principal=rangerkms/kms.ranger.test@$REALM kms_keytab=/etc/keytabs/kms.keytab hadoop_conf= unix_user=rangerkms unix_group=ranger \
 POLICY_MGR_URL=http://admin.ranger.test:6080 REPOSITORY_NAME=kms_test \
 RANGER_KMS_LOG_DIR=/var/log/ranger/kms RANGER_KMS_PID_DIR_PATH=/var/run/ranger_kms; do set_prop $f ${kv%%=*} "${kv#*=}"; done
./setup.sh || exit 1
c=ews/webapp/WEB-INF/classes/conf
x() { python3 - "$@" <<PY
import sys,xml.etree.ElementTree as E
f=sys.argv[1]
try: t=E.parse(f)
except FileNotFoundError: t=E.ElementTree(E.Element("configuration"))
r=t.getroot()
for kv in sys.argv[2:]:
    k,v=kv.split("=",1)
    for p in r.findall("property"):
        if p.findtext("name")==k: r.remove(p)
    p=E.SubElement(r,"property"); E.SubElement(p,"name").text=k; E.SubElement(p,"value").text=v
t.write(f)
PY
}
x $c/core-site.xml hadoop.security.authentication=kerberos hadoop.security.auth_to_local=DEFAULT
x $c/kms-site.xml hadoop.kms.authentication.type=kerberos hadoop.kms.authentication.kerberos.keytab=/etc/keytabs/kms.keytab hadoop.kms.authentication.kerberos.principal=HTTP/localhost@$REALM hadoop.kms.authentication.kerberos.name.rules=DEFAULT
x $c/ranger-kms-security.xml ranger.plugin.kms.policy.pollIntervalMs=2000
x $c/ranger-kms-audit.xml xasecure.audit.destination.file=true xasecure.audit.destination.file.dir=/var/log/ranger/audit xasecure.audit.destination.file.batch.batch.interval.ms=1000
# Ranger offers TLS 1.2 alone unless told otherwise.
x $c/ranger-kms-site.xml ranger.service.https.attrib.ssl.protocol=TLSv1.3 ranger.service.https.attrib.ssl.enabled.protocols=TLSv1.3,TLSv1.2
chown -R rangerkms:ranger /var/log/ranger /opt/ranger/kms/ews
./ranger-kms start; tail -F /var/log/ranger/kms/*' >/dev/null
  for _ in $(seq 1 120); do
    [ "$(curl -s --cacert "$out/ca.pem" "https://localhost:$KMS_PORT/kms/v1/keys/names" -o /dev/null -w '%{http_code}')" = 401 ] && break; sleep 2
    docker exec "$N-kms" true 2>/dev/null || { docker logs --tail 40 "$N-kms" >&2; die "Ranger KMS did not start"; }
  done

  # What a client on this machine needs.
  docker exec "$N-kdc" cat /keytabs/keyadmin.keytab > "$out/keyadmin.keytab"; chmod 0400 "$out/keyadmin.keytab"
  printf '[libdefaults]\n default_realm = %s\n dns_lookup_kdc = false\n dns_lookup_realm = false\n udp_preference_limit = 1\n[realms]\n %s = {\n  kdc = 127.0.0.1:%s\n }\n' \
    "$REALM" "$REALM" "$KDC_PORT" > "$out/krb5.conf"
  docker exec "$N-kms" sh -c 'cp /etc/keytabs/krb5.conf /etc/krb5.conf; kinit -kt /etc/keytabs/keyadmin.keytab keyadmin'
  say "Ranger KMS is on https://localhost:$KMS_PORT/kms"
}

keyadmin() { # keyadmin <resource> <body>: a request as the KMS's administrator
  docker exec "$N-kms" curl -sS --fail-with-body --negotiate -u : --cacert /etc/keytabs/ca.pem \
    -H 'content-type: application/json' -d "$2" "https://localhost:9393/kms/v1/$1" >/dev/null || die "Ranger KMS: $1"
}

case "${1:-}" in
  up) up "${2:?a directory for the client files}" ;;
  down) down ;;
  purge) down; docker volume rm "$N-dist" >/dev/null 2>&1 || true ;;
  grant) shift; grant "$@" ;;
  rollover) keyadmin "key/${2:?a key}" '{}' ;;
  audit) docker exec "$N-kms" sh -c 'cat /var/log/ranger/audit/*' ;;
  pause) docker pause "$N-kms" >/dev/null ;;
  resume) docker unpause "$N-kms" >/dev/null ;;
  *) echo "usage: $0 up <dir> | grant <dir> <key> <user=rights>... | rollover <key> | audit | pause | resume | down | purge" >&2; exit 2 ;;
esac
