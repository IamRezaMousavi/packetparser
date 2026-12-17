PROJECT := packetparser

SRC_DIR   := src
INC_DIR   := include
BUILD_DIR := build
PACKAGES  := libmariadb libpcap

CC       := cc
CXX      := c++
CFLAGS   := -O2 -Wall -Wextra $(shell pkg-config --cflags $(PACKAGES))
CXXFLAGS := $(CFLAGS) -std=c++20
LDFLAGS  :=
LDLIBS   := $(shell pkg-config --libs $(PACKAGES))

OBJS     := $(patsubst $(SRC_DIR)/%.c,$(BUILD_DIR)/%.o,$(wildcard $(SRC_DIR)/*.c))
OBJS     += $(patsubst $(SRC_DIR)/%.cpp,$(BUILD_DIR)/%.o,$(wildcard $(SRC_DIR)/*.cpp))
DEPS     := $(patsubst %.o,%.d,$(OBJS))

TARGET    := $(BUILD_DIR)/$(PROJECT)
DEB_ROOT  := $(BUILD_DIR)/deb-root
ARCH_ROOT := $(BUILD_DIR)/arch

Q := @
E := $(Q)echo

all: $(TARGET)

$(BUILD_DIR):
	$(Q) mkdir -p $@

$(TARGET): $(OBJS)
	$(E) "  LINK     " $@
	$(Q) $(CXX) $(CXXFLAGS) $(LDFLAGS) -o $@ $^ $(LDLIBS)

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.c | $(BUILD_DIR)
	$(E) "  CC       " $<
	$(Q) $(CC) $(CFLAGS) -I$(INC_DIR) -MMD -MP -c $< -o $@

$(BUILD_DIR)/%.o: $(SRC_DIR)/%.cpp | $(BUILD_DIR)
	$(E) "  CXX      " $<
	$(Q) $(CXX) $(CXXFLAGS) -I$(INC_DIR) -MMD -MP -c $< -o $@

clean:
	$(E) "  CLEAN"
	$(Q) rm -rf $(BUILD_DIR)

deb: $(TARGET)
	$(E) "  DEB"
	$(Q) install -Dm755 $< $(DEB_ROOT)/usr/bin/$(PROJECT)
	$(Q) install -Dm644 DEBIAN/control $(DEB_ROOT)/DEBIAN/control
	$(Q) dpkg-deb --root-owner-group --build $(DEB_ROOT) $(BUILD_DIR)

arch: $(TARGET)
	$(E) "  ARCH"
	$(Q) install -Dm755 $< $(ARCH_ROOT)/$(PROJECT)
	$(Q) install -Dm644 ARCH/PKGBUILD $(ARCH_ROOT)/PKGBUILD
	$(Q) cd $(ARCH_ROOT) && makepkg --force --nodeps
	$(Q) mv $(ARCH_ROOT)/*.pkg.tar.zst $(BUILD_DIR)/

-include $(DEPS)

.PHONY: all clean deb
