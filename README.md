# Packet Parser

A packet parser to save SNI, IP and ... in DB

## Getting started

### Install Deps

* `libpcap-dev`
* `libmariadb-dev`

### Compile

```bash
make
```

### Build a .deb package

The package metadata targets Ubuntu 24.04 on amd64. Run from the repository root.

```bash
make deb
```

The package is written to `build/`.

---
