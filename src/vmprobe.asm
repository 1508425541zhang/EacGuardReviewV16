.code
PUBLIC EgVmReadProbe
EgVmReadProbe PROC
    xor eax, eax
    xor ecx, ecx
    vmread rax, rcx
    ret
EgVmReadProbe ENDP
END
