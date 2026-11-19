obj-m := hgn_hook.o hgn_lp.o hgn_inline.o

KDIR ?= /lib/modules/$(shell uname -r)/build

all:
	$(MAKE) -C $(KDIR) M=$(CURDIR) modules
