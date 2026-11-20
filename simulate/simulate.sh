#!/usr/bin/env bash
# C6 - Attack simulator (Team 1, Person 5)
# Usage: bash simulate/simulate.sh http://<laptop-A-ip>:8080
# TODO: several fake IPs via the X-Forwarded-For header, each with a behavior:
#       scanner, SQL injection, XSS, path traversal, brute-force login, one slow human-like visitor.
# Lab use only: run against our own Laptop A.
TARGET="${1:?usage: simulate.sh <target-url>}"
echo "Target: $TARGET (TODO: implement)"
