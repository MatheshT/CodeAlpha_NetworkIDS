# Network Intrusion Detection System using Snort

## Overview
This project demonstrates a basic Network Intrusion Detection System (IDS) using Snort 3 on Kali Linux.

## Tools Used
- Kali Linux
- Snort 3

## Custom Rule
alert icmp any any -> any any ( msg:"ICMP Ping Detected"; sid:1000001; rev:1; )

## Result
The IDS successfully detected ICMP ping traffic and generated real-time alerts.

Author: Mathesh T
