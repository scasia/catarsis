PREFIX ?= $(HOME)/.local/bin

.PHONY: all runtime tools droplet install clean

all: runtime

runtime:
	python3 runtime/build_runtime.py

tools:
	clang -O2 -arch x86_64 -mmacosx-version-min=10.15 tools/cf2dyldinfo.c -o tools/cf2dyldinfo

droplet:
	rm -rf Catarsis.app
	osacompile -o Catarsis.app \
	  -e 'on open droppedItems' \
	  -e '  repeat with itemPath in droppedItems' \
	  -e '    set p to quoted form of POSIX path of itemPath' \
	  -e '    do shell script "$(CURDIR)/bin/catarsis " & p & " >/tmp/catarsis-droplet.log 2>&1 &"' \
	  -e '  end repeat' \
	  -e 'end open' \
	  -e 'on run' \
	  -e '  set chosenApp to choose file of type {"com.apple.application-bundle"} with prompt "Choose a modern macOS app to run on Catalina with Catarsis:"' \
	  -e '  set p to quoted form of POSIX path of chosenApp' \
	  -e '  do shell script "$(CURDIR)/bin/catarsis " & p & " >/tmp/catarsis-droplet.log 2>&1 &"' \
	  -e 'end run'

install: runtime
	mkdir -p $(PREFIX)
	ln -sf $(CURDIR)/bin/catarsis $(PREFIX)/catarsis
	ln -sf $(CURDIR)/bin/catarsis-auto $(PREFIX)/catarsis-auto
	@echo "Installed symlinks in $(PREFIX). Run 'catarsis-auto enable' to activate Finder/Dock/open integration."

clean:
	rm -rf runtime/missing_frameworks runtime/*.dylib runtime/src/fw_* runtime/src/catarsis_symbols.m tools/cf2dyldinfo Catarsis.app
