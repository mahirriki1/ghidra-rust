// Original RV32 ILP32D fixture. Analysis only. No runtime or system calls.
// C.JAL uses the RV32 interpretation of the compressed encoding at +6.
.text
.balign 2
.global rv_entry
rv_entry:
.2byte 0x1141     //  0  c.addi sp, -16
.4byte 0x00112423 //  2  sw ra, 8(sp)
.2byte 0x2801     //  6  c.jal rv_increment
.2byte 0x0001     //  8  c.nop
.4byte 0x00812083 // 10  lw ra, 8(sp)
.4byte 0x01010113 // 14  addi sp, sp, 16
.2byte 0x8082     // 18  c.jr ra
.2byte 0x0001     // 20  c.nop (padding)
.global rv_increment
rv_increment:
.4byte 0x00050563 // 22  beq a0, zero, zero_result
.4byte 0x00350513 // 26  addi a0, a0, 3
.2byte 0x8082     // 30  c.jr ra
zero_result:
.4byte 0x00700513 // 32  addi a0, zero, 7
.4byte 0x00008067 // 36  jalr zero, 0(ra)
