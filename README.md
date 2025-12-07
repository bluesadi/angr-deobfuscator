# angr-deobfuscator

angr decompiler with deobfuscation enhancement.

## Installation
Use the following commands to install angr-deobfuscator in your virtual Python environment:
```
pip install setuptools
pip install setuptools-rust
pip install git+https://github.com/angr/archinfo.git@48576b94cce982ef526ed896da3bdbd9c42acfbd
pip install git+https://github.com/angr/claripy.git@1c9c0b1bbb4c2a92477eab7f9331821741234af9
pip install git+https://github.com/angr/pyvex.git@7c82a6dd7f003691bae1c8d9f76264bfc9dfe154
pip install git+https://github.com/angr/cle.git@26928ca3aae02c2306c9e268654a0a3a3c573a78
pip install --no-build-isolation -e .
pip install git+https://github.com/angr/angr-management.git@d4d0751eff067bd91905a1ee73362afb19fd0e83
```

## Features

### Deflattening
The [Deflattening](https://github.com/bluesadi/angr-deobfuscator/tree/master/angr/analyses/decompiler/optimization_passes/deobfuscator/deflattening.py) optimization pass deobfuscates control flow flattened functions.
[Control flow flattening](https://github.com/obfuscator-llvm/obfuscator/wiki/Control-Flow-Flattening) replaces the original control flow of a function with a dispatcher loop that uses a state variable to determine which basic block to execute next.
A control flow flattened function typically has a structure similar to the following pseudocode:
```c
long long _main(unsigned int a0, struct_0 *a1)
{
    unsigned long v0;  // [bp-0x70]
    unsigned int v1;  // [bp-0x68]
    unsigned int v2;  // [bp-0x64]
    char *v3;  // [bp-0x10]
    char v4;  // [bp+0x0]
    unsigned int v5;  // w8
    unsigned long long v6;  // x0
    unsigned int v7;  // w8

    v3 = &v4;
    if (a0 == 2)
        v5 = 1390839784;
    else
        v5 = 2977910397;
    v1 = v5;
    while (true)
    {
        while (true)
        {
            if (860782464 >= v1)
            {
                if (v1 == 2977910397)
                {
                    v0 = a1->field_0;
                    _printf("Usage: %s <flag>\n");
                    v1 = 2278444597;
                    v2 = 1;
                    continue;
                }
                else if (v1 == 3456427856)
                {
                    v6 = "Correct! You got the flag.";
                }
                else
                {
                    if (v1 == 2278444597)
                        return v2;
                    continue;
                }
            }
            else
            {
                if (v1 != 860782465)
                {
                    if (v1 == 1390839784)
                        break;
                    continue;
                }
                else
                {
                    v6 = "Wrong flag.";
                }
            }
            _puts(v6);
            v1 = 2278444597;
            v2 = 0;
        }
        if ((unsigned int)(unsigned long long)check(a1->field_8))
            v7 = 3456427856;
        else
            v7 = 860782465;
        v1 = v7;
    }
}
```
The key idea of deflattening is simple - after identifying the dispatcher loop and the state variable, we can reconstruct the original control flow by replacing the dispatcher loop with direct jumps to the basic blocks based on the values of the state variable.
The deflattening pass in angr-deobfuscator implements this idea by performing the following steps:
1. Identify the dispatcher blocks and the state variable.
2. Analyze the dispatcher blocks to determine the possible values of the state variable and the corresponding basic blocks.
3. In the obfuscated control flow graph, after the state variable is assigned with a new value, the basic block then jumps back to the dispatcher loop header. We replace the jump with a direct jump to the corresponding basic block based on the new value of the state variable.
4. Remove the dispatcher blocks and state variable assignments from the control flow graph.

After applying the deflattening pass, the control flow of the above function is reconstructed to the following pseudocode:
```c
long long _main(unsigned int a0, struct_0 *a1)
{
    unsigned long v0;  // [bp-0x70]
    unsigned int v2;  // [bp-0x64]
    char *v3;  // [bp-0x10]
    char v4;  // [bp+0x0]
    unsigned long long v5;  // x0

    v3 = &v4;
    if (a0 == 2)
    {
        if ((unsigned int)(unsigned long long)check(a1->field_8))
            v5 = "Correct! You got the flag.";
        else
            v5 = "Wrong flag.";
        _puts(v5);
        v2 = 0;
    }
    else
    {
        v0 = a1->field_0;
        _printf("Usage: %s <flag>\n");
        v2 = 1;
    }
    return v2;
}
```