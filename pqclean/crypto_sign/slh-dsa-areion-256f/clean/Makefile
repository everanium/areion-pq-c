# This Makefile can be used with GNU Make or BSD Make

CC ?= cc
AR ?= ar
RM ?= rm -f
PQ_DIR = ../../../..
AREION_C_DIR ?= ../../../../../areion-c

LIB = libslh-dsa-areion-256f_clean.a
HEADERS = api.h $(PQ_DIR)/areion_pq.h $(PQ_DIR)/areion_pq_internal.h $(AREION_C_DIR)/areion.h $(AREION_C_DIR)/areion_internal.h
OBJECTS = sign.o \
	pq_constants.o \
	pq_cpu.o \
	pq_cpu_other.o \
	areion_pq_purec.o \
	areion_pq_other.o \
	asura_pq_purec.o \
	asura_pq_other.o \
	base_constants.o \
	base_cpu.o \
	base_cpu_other.o \
	areion_purec.o \
	areion_other.o \
	rijndael_purec.o \
	rijndael_other.o \
	vistrutah_purec.o \
	vistrutah_other.o \
	asura_purec.o \
	asura_other.o

CFLAGS = -O3 -Wall -Wextra -Wpedantic -Werror -Wmissing-prototypes -Wredundant-decls -std=c99 \
	-DAREION_PQ_FORCE_PORTABLE -DAREION_FORCE_PORTABLE -DAREION_API= \
	-I. -I$(PQ_DIR) -I$(AREION_C_DIR) $(EXTRAFLAGS)

.PHONY: all clean

all: $(LIB)

sign.o: sign.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ sign.c

pq_constants.o: $(PQ_DIR)/constants.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(PQ_DIR)/constants.c

pq_cpu.o: $(PQ_DIR)/cpu.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(PQ_DIR)/cpu.c

pq_cpu_other.o: $(PQ_DIR)/cpu_other.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(PQ_DIR)/cpu_other.c

areion_pq_purec.o: $(PQ_DIR)/areion_pq_purec.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(PQ_DIR)/areion_pq_purec.c

areion_pq_other.o: $(PQ_DIR)/areion_pq_other.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(PQ_DIR)/areion_pq_other.c

asura_pq_purec.o: $(PQ_DIR)/asura_pq_purec.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(PQ_DIR)/asura_pq_purec.c

asura_pq_other.o: $(PQ_DIR)/asura_pq_other.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(PQ_DIR)/asura_pq_other.c

base_constants.o: $(AREION_C_DIR)/constants.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/constants.c

base_cpu.o: $(AREION_C_DIR)/cpu.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/cpu.c

base_cpu_other.o: $(AREION_C_DIR)/cpu_other.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/cpu_other.c

areion_purec.o: $(AREION_C_DIR)/areion_purec.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/areion_purec.c

areion_other.o: $(AREION_C_DIR)/areion_other.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/areion_other.c

rijndael_purec.o: $(AREION_C_DIR)/rijndael_purec.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/rijndael_purec.c

rijndael_other.o: $(AREION_C_DIR)/rijndael_other.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/rijndael_other.c

vistrutah_purec.o: $(AREION_C_DIR)/vistrutah_purec.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/vistrutah_purec.c

vistrutah_other.o: $(AREION_C_DIR)/vistrutah_other.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/vistrutah_other.c

asura_purec.o: $(AREION_C_DIR)/asura_purec.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/asura_purec.c

asura_other.o: $(AREION_C_DIR)/asura_other.c $(HEADERS)
	$(CC) $(CFLAGS) -c -o $@ $(AREION_C_DIR)/asura_other.c

$(LIB): $(OBJECTS)
	$(AR) -r $@ $(OBJECTS)

clean:
	$(RM) $(OBJECTS)
	$(RM) $(LIB)
