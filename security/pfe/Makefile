#
# Makefile for the MSM specific security device drivers.
#

ccflags-y += -Isecurity/selinux -Isecurity/selinux/include -Ifs/ecryptfs
ccflags-y += -Ifs/ext4

obj-$(CONFIG_PFT) += pft.o
ifeq ($(CONFIG_PFK),y)
obj-$(CONFIG_PFK) += pfk.o pfk_kc.o pfk_ice.o pfk_ext4.o pfk_ecryptfs.o
else ifeq ($(CONFIG_CRYPTO_DEV_QCOM_ICE),y)
# Reuse the legacy TZ ICE key SCM helper from modern blk-crypto keyslots.
obj-y += pfk_ice.o
endif
