// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

// Author:AngelToms
// 运行正常的脚本：逻辑是解压so
// frida -H localhost:1234 -F -l .\fs_uncompress.js
'use strict';
// int uncompress(Bytef *dest, uLongf *destLen, const Bytef *source, uLong sourceLen);
const TARGET_MODULE = "libjiagu.so";
const TARGET_OFFSET = 0x40f4;

let hooked = false;
let timer = null;
let decrypt_data_addr = 0;

function hook_uncompress(module) {

    if (hooked) return;

    const target = module.base.add(TARGET_OFFSET);
	

    console.log("[+] Module: " + module.path);
    console.log("[+] Base: " + module.base);
    console.log("[+] Target: " + target);

    Interceptor.attach(target, {

        onEnter: function (args) {

            console.log("[+] uncompress called");
			
			console.log("dest = " + args[0]);
			console.log("destLen = " + args[1].readPointer());
			console.log("source = " + args[2]);
			console.log("sourceLen = " + args[3]);

			decrypt_data_addr = args[0];
			
			console.log("===source============================================");
            console.log(hexdump(args[2], {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));
			
			console.log("===before unzip======================================");
			console.log(hexdump(args[0], {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));




        },

        onLeave: function (retval) {
			console.log("===after unzip=======================================");
            console.log(hexdump(decrypt_data_addr, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));
			
        }
    });

    hooked = true;
    clearInterval(timer);

    console.log("[+] Hook installed");
}

function find_module() {

    if (hooked) return;

    const modules = Process.enumerateModules();

    for (const module of modules) {

        if (module.name === TARGET_MODULE) {
            hook_uncompress(module);
            return;
        }
    }
}

setImmediate(function () {

    console.log("[+] Script started");

    find_module();

    if (!hooked) {

        console.log("[+] Waiting for libjiagu.so");

        timer = setInterval(find_module, 1);
    }
});
