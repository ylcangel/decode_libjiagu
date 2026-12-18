// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

// Author:AngelToms
// 运行正常的脚本：逻辑是解压解密so
// frida -H localhost:1234 -F -l .\fs_decrypt_entry.js
'use strict';

const TARGET_MODULE = "libjiagu.so";
const TARGET_OFFSET = 0xf3b8;

let hooked = false;
let timer = null;
let decrypt_data_addr = 0;
let decrypt_data_len_ptr = 0;

function hook_uncompress_entry(module) {

    if (hooked) return;

    const target = module.base.add(TARGET_OFFSET);
	

    console.log("[+] Module: " + module.path);
    console.log("[+] Base: " + module.base);
    console.log("[+] Target: " + target);

    Interceptor.attach(target, {

        onEnter: function (args) {

            console.log("[+] decrypt entry called");
			decrypt_data_addr = args[0];
			var p0 = args[0].readPointer();          // [args + 0x0]
			var p1 = args[0].add(0x4).readPointer(); // [args + 0x4]
			var p2 = args[0].add(0x8).readPointer(); // [args + 0x8]
			var p3 = args[0].add(0xc).readPointer(); // [args + 0xc]
			var p4 = args[0].add(0x10).readPointer(); // [args + 0xc]
			var p5 = args[0].add(0x14).readPointer(); // [args + 0xc]
			var p6 = args[0].add(0x18).readUInt(); // [args + 0xc]
			
			
			console.log("decrypt struct addr = " + args[0]);
			console.log("funcs = " + p0);
			console.log("source = " + p1);
			console.log("dataLen = " + p2);
			console.log("destAddr = " + p3);
			console.log("unCompressLen = " + p4);
			console.log("key addr = " + p5);
			console.log("keylen = " + p6);

			/*
			console.log("====struct===========================================");
			console.log(hexdump(args[0], {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));
			*/
			
			console.log("====source===========================================");
			
			console.log(hexdump(p1, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));
			
			
        },

        onLeave: function (retval) {
			var p0 = decrypt_data_addr.readPointer();          // [args + 0x0]
			var p1 = decrypt_data_addr.add(0x4).readPointer(); // [args + 0x4]
			var p2 = decrypt_data_addr.add(0x8).readPointer(); // [args + 0x8]
			var p3 = decrypt_data_addr.add(0xc).readPointer(); // [args + 0xc]
			var p4 = decrypt_data_addr.add(0x10).readPointer(); // [args + 0xc]
			var p5 = decrypt_data_addr.add(0x14).readPointer(); // [args + 0xc]
			var p6 = decrypt_data_addr.add(0x18).readUInt(); // [args + 0xc]

			console.log("funcs = " + p0);
			console.log("source = " + p1);
			console.log("dataLen = " + p2);
			console.log("destAddr = " + p3);
			console.log("unCompressLen = " + p4);
			console.log("key addr = " + p5);
			console.log("keylen = " + p6);
			
			/*
			console.log("====struct===========================================");
			console.log(hexdump(decrypt_data_addr, {
                offset: 0,
                length: 0x20,
                header: true,
                ansi: true
            }));
			*/
			
			console.log("====dest=============================================");
			
			console.log(hexdump(p3, {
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
            hook_uncompress_entry(module);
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
