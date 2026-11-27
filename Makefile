# PowerSnitch
#   make test     build and run the portable core's tests (any POSIX host)
#   make          on Haiku/Renku also build powersnitch_server and pscli

CXX ?= g++
override CXXFLAGS += -std=c++17 -O2 -Wall -Wextra -Wno-multichar

UNAME := $(shell uname -s)

CORE_SRC := $(wildcard src/core/*.cpp)
CORE_OBJ := $(patsubst src/%.cpp,build/%.o,$(CORE_SRC))
CORE_HDR := $(wildcard src/core/*.h)

APP_SRC := $(wildcard src/app/*.cpp)
APP_OBJ := $(patsubst src/%.cpp,build/%.o,$(APP_SRC))
APP_HDR := $(wildcard src/app/*.h src/common/*.h)
PRIVATE := /boot/system/develop/headers/private

SERVER_SRC := $(wildcard src/server/*.cpp)
SERVER_OBJ := $(patsubst src/%.cpp,build/%.o,$(SERVER_SRC))
SERVER_HDR := $(wildcard src/server/*.h src/server/kernel/*.h src/common/*.h)

ifeq ($(UNAME),Haiku)
LDLIBS += -lnetwork
TARGETS := build/PowerSnitch build/powersnitch_server build/pscli
else
TARGETS :=
endif

APP_SIG := application/x-vnd.PowerSnitch
CATALOG_SRC := $(APP_SRC) src/app/catalog/CoreStrings.cpp
TRANSLATIONS := $(filter-out en,$(basename $(notdir $(wildcard locales/*.catkeys))))

.PHONY: all test clean catkeys
all: $(TARGETS) test

build/core/%.o: src/core/%.cpp $(CORE_HDR)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -Isrc/core -c $< -o $@

build/server/%.o: src/server/%.cpp $(CORE_HDR) $(SERVER_HDR)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -Isrc/core -Isrc/common -Isrc/server -c $< -o $@

build/app/%.o: src/app/%.cpp $(CORE_HDR) $(APP_HDR)
	@mkdir -p $(dir $@)
	$(CXX) $(CXXFLAGS) -Isrc/core -Isrc/common -I$(PRIVATE)/interface -I$(PRIVATE)/shared -c $< -o $@

build/%.rsrc: res/%.rdef res/icon.rdef
	@mkdir -p build
	cat $^ > build/$*.full.rdef
	rc -o $@ build/$*.full.rdef

# locales/en.catkeys: every text the app (and its core) shows, for translators.
# src/app/catalog/CoreStrings.cpp is generated on a host with Python:
#   python3 tools/core-strings.py src/app/catalog/CoreStrings.cpp
catkeys:
	@mkdir -p build locales
	cat $(CATALOG_SRC) > build/catalog-all.cpp
	$(CXX) -E -P -x c++ -DB_COLLECTING_CATKEYS -Isrc/core -Isrc/common -Isrc/app \
		-I$(PRIVATE)/interface -I$(PRIVATE)/shared build/catalog-all.cpp > build/catalog.pre
	collectcatkeys -s $(APP_SIG) -o locales/en.catkeys build/catalog.pre

build/PowerSnitch: $(APP_OBJ) $(CORE_OBJ) build/PowerSnitch.rsrc $(wildcard locales/*.catkeys)
	$(CXX) $(LDFLAGS) $(APP_OBJ) $(CORE_OBJ) -o $@ -lbe -ltracker -llocalestub -lcolumnlistview $(LDLIBS)
	xres -o $@ build/PowerSnitch.rsrc
	for lang in $(TRANSLATIONS); do \
		linkcatkeys -tr -o $@ -l $$lang -s $(APP_SIG) locales/$$lang.catkeys || exit 1; \
	done
	mimeset -f $@

build/core_test: tests/core_test.cpp $(CORE_OBJ)
	$(CXX) $(CXXFLAGS) -Isrc/core $^ -o $@ $(LDLIBS)

build/powersnitch_server: $(SERVER_OBJ) $(CORE_OBJ) build/powersnitch_server.rsrc
	$(CXX) $(LDFLAGS) $(SERVER_OBJ) $(CORE_OBJ) -o $@ -lbe -lbnetapi $(LDLIBS)
	xres -o $@ build/powersnitch_server.rsrc
	mimeset -f $@

build/pscli: tools/pscli.cpp $(CORE_OBJ) $(SERVER_HDR)
	$(CXX) $(LDFLAGS) $(CXXFLAGS) -Isrc/core -Isrc/common tools/pscli.cpp $(CORE_OBJ) -o $@ -lbe $(LDLIBS)

test: build/core_test
	./build/core_test

clean:
	rm -rf build
