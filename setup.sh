#!/usr/bin/env bash
# ============================================================
# NetSentinel — One-Command Project Setup
# ============================================================
set -euo pipefail

CYAN='\033[0;36m'
GREEN='\033[0;32m'
RED='\033[0;31m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${CYAN}╔══════════════════════════════════════════╗${NC}"
echo -e "${CYAN}║      NetSentinel — Project Setup         ║${NC}"
echo -e "${CYAN}╚══════════════════════════════════════════╝${NC}"
echo ""

# --- Check Python ---
echo -e "${YELLOW}[1/5]${NC} Checking Python version..."
if command -v python3 &>/dev/null; then
    PY_VERSION=$(python3 --version 2>&1)
    echo -e "  ${GREEN}✓${NC} $PY_VERSION"
else
    echo -e "  ${RED}✗ Python3 not found. Install Python 3.10+${NC}"
    exit 1
fi

# --- Create Virtual Environment ---
echo -e "${YELLOW}[2/5]${NC} Creating virtual environment..."
if [ ! -d "venv" ]; then
    python3 -m venv venv
    echo -e "  ${GREEN}✓${NC} Virtual environment created"
else
    echo -e "  ${GREEN}✓${NC} Virtual environment already exists"
fi
source venv/bin/activate

# --- Install Dependencies ---
echo -e "${YELLOW}[3/5]${NC} Installing Python dependencies..."
pip install --upgrade pip -q
pip install -r requirements.txt -q
echo -e "  ${GREEN}✓${NC} Dependencies installed"

# --- Check Redis ---
echo -e "${YELLOW}[4/5]${NC} Checking Redis..."
if command -v redis-server &>/dev/null; then
    REDIS_VERSION=$(redis-server --version | head -1)
    echo -e "  ${GREEN}✓${NC} $REDIS_VERSION"
else
    echo -e "  ${YELLOW}⚠${NC} Redis not found. Install with: brew install redis"
fi

# --- Check Zeek ---
echo -e "${YELLOW}[5/5]${NC} Checking Zeek..."
if command -v zeek &>/dev/null; then
    ZEEK_VERSION=$(zeek --version 2>&1 | head -1)
    echo -e "  ${GREEN}✓${NC} $ZEEK_VERSION"
else
    echo -e "  ${YELLOW}⚠${NC} Zeek not found. Install with: brew install zeek"
fi

# --- Create Required Directories ---
mkdir -p models logs data

echo ""
echo -e "${GREEN}╔══════════════════════════════════════════╗${NC}"
echo -e "${GREEN}║         Setup Complete!                  ║${NC}"
echo -e "${GREEN}╚══════════════════════════════════════════╝${NC}"
echo ""
echo -e "Activate venv:  ${CYAN}source venv/bin/activate${NC}"
echo -e "Start Redis:    ${CYAN}brew services start redis${NC}"
echo -e "Run system:     ${CYAN}python main.py${NC}"
