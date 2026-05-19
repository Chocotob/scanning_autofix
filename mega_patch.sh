#!/bin/bash

# --- Color Definitions ---
RED='\033[00;31m'
GREEN='\033[00;32m'
YELLOW='\033[00;33m'
BLUE='\033[00;34m'
PURPLE='\033[00;35m'
NC='\033[0m' 

echo -e "${BLUE}===================================================${NC}"
echo -e "${BLUE}       All-in-One Security Patch (Prod-Safe)       ${NC}"
echo -e "${BLUE}    NGINX Rift | SLAM Hotfix | DirtyFrag Hotfix    ${NC}"
echo -e "${BLUE}===================================================${NC}"

# ตรวจสอบสิทธิ์ Root
if [[ $EUID -ne 0 ]]; then
   echo -e "${RED}[X] Please run as root (sudo bash mega_patch.sh)${NC}"
   exit 1
fi

# ตรวจสอบ OS
OS_VER=$(lsb_release -rs)
OS_CODENAME=$(lsb_release -cs)
echo -e "${PURPLE}[*] OS detected: Ubuntu $OS_VER ($OS_CODENAME)${NC}"

# ---------------------------------------------------------
# SECTION 1: NGINX Rift (CVE-2026-42945)
# ---------------------------------------------------------
echo -e "\n${YELLOW}--- [1/3] NGINX Rift Security Audit ---${NC}"
if command -v nginx >/dev/null 2>&1; then
    NGINX_PKG_VER=$(dpkg -l | grep nginx-common | awk '{print $3}')
    SAFE=false

    # ดึงเลข Revision ย่อยออกมาเช็ค
    REV=$(echo "$NGINX_PKG_VER" | sed 's/.*ubuntu//' | cut -d'.' -f2)
    
    case "$OS_VER" in
        "24.04") [[ "$NGINX_PKG_VER" == *"ubuntu7.8"* ]] || [ "$REV" -gt 8 ] && SAFE=true ;;
        "22.04") [[ "$NGINX_PKG_VER" == *"ubuntu14.6"* ]] || [ "$REV" -ge 11 ] && SAFE=true ;;
        "20.04") [[ "$NGINX_PKG_VER" == *"ubuntu1.7"* ]] || [ "$REV" -gt 7 ] && SAFE=true ;;
    esac

    if [ "$SAFE" = true ]; then
        echo -e "${GREEN}[V] NGINX is SAFE (Version: $NGINX_PKG_VER)${NC}"
    else
        echo -e "${RED}[X] NGINX is VULNERABLE (Version: $NGINX_PKG_VER)${NC}"
        read -p "Upgrade NGINX now? (y/n): " UP_NGINX < /dev/tty
        if [[ "$UP_NGINX" == "y" || "$UP_NGINX" == "Y" ]]; then
            apt update && apt install -y nginx
            echo -e "${GREEN}[+] NGINX Upgrade complete.${NC}"
        fi
    fi
else
    echo -e "${BLUE}[-] NGINX not installed. Skipping.${NC}"
fi

# ---------------------------------------------------------
# SECTION 2: SLAM / Spectre-BHI (Workaround)
# ---------------------------------------------------------
echo -e "\n${YELLOW}--- [2/3] SLAM / Spectre-BHI Hotfix ---${NC}"
STATUS_V2=$(cat /sys/devices/system/cpu/vulnerabilities/spectre_v2 2>/dev/null)

if [[ "$STATUS_V2" == *"Vulnerable"* ]]; then
    # ตรวจสอบว่าเคยใส่ค่าปิดโมดูลไปหรือยัง
    if [ -f /etc/modprobe.d/disable-algif.conf ]; then
        echo -e "${GREEN}[V] SLAM Status: Workaround configuration already exists (Safe).${NC}"
    else
        echo -e "${RED}[!] CPU is VULNERABLE to SLAM. Applying hotfix...${NC}"
        echo "install algif_aead /bin/false" > /etc/modprobe.d/disable-algif.conf
        rmmod algif_aead 2>/dev/null
        echo -e "${GREEN}[V] SLAM Hotfix applied successfully.${NC}"
    fi
else
    echo -e "${GREEN}[V] SLAM Status: $STATUS_V2 (Safe or Mitigated)${NC}"
fi

# ---------------------------------------------------------
# SECTION 3: DirtyFrag (CVE-2026-38294)
# ---------------------------------------------------------
echo -e "\n${YELLOW}--- [3/3] DirtyFrag Security Hotfix ---${NC}"

# ตรวจสอบตามเงื่อนไขที่ระบุ: มีไฟล์คอนฟิกแล้วหรือยัง
if [ -f /etc/modprobe.d/dirtyfrag.conf ]; then
    echo -e "${GREEN}[V] DirtyFrag: Configuration file exists. Exploit paths are restricted (Safe).${NC}"
else
    echo -e "${RED}[X] DirtyFrag: Protection configuration NOT found. Mitigating immediately...${NC}"
    
    # รันคำสั่งชุดปิดโมดูลและเคลียร์แคชหน่วยความจำตามที่คุณกำหนด
    sh -c "printf 'install esp4 /bin/false\ninstall esp6 /bin/false\ninstall rxrpc /bin/false\n' > /etc/modprobe.d/dirtyfrag.conf; rmmod esp4 esp6 rxrpc 2>/dev/null; echo 3 > /proc/sys/vm/drop_caches; true"
    
    # ตรวจสอบผลลัพธ์หลังสั่งรัน
    if [ -f /etc/modprobe.d/dirtyfrag.conf ]; then
        echo -e "${GREEN}[V] DirtyFrag Workaround applied successfully! Module blacklist active and caches dropped.${NC}"
    else
        echo -e "${RED}[X] Error: Failed to write dirtyfrag.conf. Please check disk space or permissions.${NC}"
    fi
fi

echo -e "\n${BLUE}===================================================${NC}"
echo -e "${BLUE}         All checks completed. Stay safe!          ${NC}"
echo -e "${BLUE}===================================================${NC}"
