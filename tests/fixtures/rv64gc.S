// Original RV64 LP64D fixture with compressed instructions. Analysis only.
// Each comment gives the byte offset from rv_entry in the linked test ELF.
.text
.balign 2
.global rv_entry
rv_entry:
.2byte 0x1141     //  0  c.addi sp, -16
.4byte 0x00113423 //  2  sd ra, 8(sp)
.4byte 0x010000ef //  6  jal ra, rv_increment
.4byte 0x00813083 // 10  ld ra, 8(sp)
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
