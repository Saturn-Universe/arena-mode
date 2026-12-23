FROM polaris/saturn-sandbox-re:latest

USER root

ENV DEBIAN_FRONTEND=noninteractive \
    TERM=xterm-256color

RUN echo "wireshark-common wireshark-common/install-setuid boolean false" | debconf-set-selections \
    && apt-get update \
    && apt-get install -y --no-install-recommends \
        ncurses-term \
        tshark \
        wireshark-common \
        tcpdump \
        tcpreplay \
        libpcap-dev \
        foremost \
        sqlite3 \
        iproute2 \
        net-tools \
        iputils-ping \
        dnsutils \
        cabextract \
        libimage-exiftool-perl \
        steghide \
        sox \
        can-utils \
        mosquitto-clients \
        u-boot-tools \
        device-tree-compiler \
        lzop \
        hexedit \
        libxml2-dev \
        libxslt1-dev \
    && for pkg in libsnap7-1 libsnap7-1t64 libsnap7-dev cramfsswap; do \
        apt-get install -y --no-install-recommends "$pkg" || echo "APT_SKIP:$pkg"; \
       done \
    && rm -rf /var/lib/apt/lists/*

RUN set -eu; \
    umask 022; \
    unset PIP_TARGET; \
    PIP=/opt/saturn-sec-venv/bin/pip; \
    PY=/opt/saturn-sec-venv/bin/python3; \
    REPORT=/opt/ics-install-report.txt; \
    : > "$REPORT"; \
    "$PIP" freeze > /tmp/venv-before.txt; \
    PRIMARY_IDX="https://pypi.tuna.tsinghua.edu.cn/simple"; \
    FALLBACK_IDX="https://pypi.org/simple"; \
    install_pkg() { \
        pkg="$1"; \
        echo ">>> Installing $pkg"; \
        if "$PIP" install --no-cache-dir --upgrade-strategy only-if-needed \
            -i "$PRIMARY_IDX" "$pkg"; then \
            echo "PIP_OK:$pkg" >> "$REPORT"; \
        elif "$PIP" install --no-cache-dir --upgrade-strategy only-if-needed \
            -i "$FALLBACK_IDX" "$pkg"; then \
            echo "PIP_OK_FALLBACK:$pkg" >> "$REPORT"; \
        else \
            echo "PIP_SKIP:$pkg" >> "$REPORT"; \
        fi; \
    }; \
    # PCAP / Traffic / DFIR / Malware
    for pkg in \
        scapy dpkt pyshark construct crcmod libscrc chardet \
        python-magic python-evtx regipy defusedxml openpyxl pypdf oletools \
    ; do install_pkg "$pkg"; done; \
    # Siemens (S7comm / S7comm+ / Profinet)
    for pkg in python-snap7 pys7; do install_pkg "$pkg"; done; \
    # Modbus (Schneider / Delta / ABB / Wago / Inovance / Fatek / generic)
    for pkg in pymodbus pyModbusTCP minimalmodbus modbus-tk uModbus; do install_pkg "$pkg"; done; \
    # Rockwell / Allen-Bradley (EtherNet/IP / CIP)
    for pkg in pycomm3 cpppo pylogix; do install_pkg "$pkg"; done; \
    # Mitsubishi (MELSEC / MC Protocol)
    for pkg in pymcprotocol; do install_pkg "$pkg"; done; \
    # OMRON (FINS)
    for pkg in fins omron-fins; do install_pkg "$pkg"; done; \
    # Beckhoff (TwinCAT / ADS)
    for pkg in pyads; do install_pkg "$pkg"; done; \
    # OPC UA (multi-vendor SCADA)
    for pkg in asyncua; do install_pkg "$pkg"; done; \
    # Power Grid & Energy (IEC 60870-5-104/101, DNP3, DLMS/COSEM, IEC 61850)
    for pkg in c104 gurux-dlms pydnp3 dnp3-python iec60870; do install_pkg "$pkg"; done; \
    # Building Automation (BACnet / KNX)
    for pkg in bacpypes3 xknx; do install_pkg "$pkg"; done; \
    # IIoT / Fieldbus / Automotive (MQTT, CoAP, CAN, CANopen, J1939, Profibus)
    for pkg in paho-mqtt aiocoap python-can cantools canopen pyj1939 pyprofibus; do install_pkg "$pkg"; done; \
    # OT/IT pivoting & AD + Memory forensics (best-effort; keep existing core pins intact)
    for pkg in ldap3 pysmb impacket volatility3; do install_pkg "$pkg"; done; \
    chmod 644 "$REPORT"; \
    "$PIP" freeze > /tmp/venv-after.txt; \
    chmod 644 /tmp/venv-before.txt /tmp/venv-after.txt; \
    echo "=== REPORT SUMMARY ==="; \
    cat "$REPORT"

USER saturn

RUN /opt/saturn-sec-venv/bin/python3 -c "import angr, pwn, capstone, z3, cryptography, scapy, dpkt, pyshark, pymodbus, snap7, asyncua, pycomm3, pymcprotocol; print('CORE_CHECK_OK_AS_SATURN')"
