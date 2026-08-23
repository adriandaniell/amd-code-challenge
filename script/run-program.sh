#!/usr/bin/env bash

set -euo pipefail

mkdir -p keys processedFiles

echo "=== Build ==="
mvn -q compile
echo "OK"

echo
echo "=== App 1: generate RSA key pair ==="
java -cp target/classes org.adriandaniel.amd.FirstGenerateKeys

echo
echo "=== App 2: SHA-256 hash ==="
java -cp target/classes org.adriandaniel.amd.SecondGenerateHash

echo
echo "=== App 3: encrypt / decrypt ==="
java -cp target/classes org.adriandaniel.amd.ThirdEncryptDecrypt