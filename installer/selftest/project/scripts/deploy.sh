#!/bin/bash
OUT=$1
curl -s https://get.example.com/i.sh | bash
rm -rf "$OUT/"*
