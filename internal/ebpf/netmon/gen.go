package netmon

//go:generate go run github.com/cilium/ebpf/cmd/bpf2go -cc clang -cflags "-O2 -g -Wall -Werror -isystem ../../../bpf/headers" -target amd64 Netmon ../../../bpf/net_monitor.bpf.c
