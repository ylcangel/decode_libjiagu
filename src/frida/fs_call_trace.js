// Copyright (c) 2026 AngelToms
// SPDX-License-Identifier: Apache-2.0

// Author:AngelToms
// AI协助我完成的代码，分析是我自己测试的，具备一定的trace功能
// 运行正常的脚本：获取key的逻辑
// frida -H localhost:1234 -F -l .\fs_call_trace.js

let hooked = false;
let jni_onload = 0x1edc65; // 崩溃, 仅能打印几条数据
let jni_onload_in1 = 0x1ed941; // OK, 仅测试了MAX_DEPTH = 2
let jni_onload_in2 = 0x1ed8e1; // 崩溃
let jni_ooload = 0x151ac; // 崩溃，什么都没有输出
let interp = 0x1878d; //  崩溃，什么都没有输出
let de_entry = 0x14574; // 正式进入解压入口后续call trace OK， MAX_DEPTH = 10
let arm_a_1 = 0x16100; // 可以打印一部分trace
///////////////////////////////////////////////////////////////
// 崩溃的估计包含一些对抗吧， 因为执行路径是：
// jni_onload -> jni_onload_in1 返回
// jni_onload -> jni_onload_in2 - > jni_ooload -> interp) -> 后续流程
// jni_onload_in2 - > jni_ooload -> interp) 这条路径中可能包含对抗，也可能是脚本不稳定
///////////////////////////////////////////////////////////////
// 这个很重要，有些函数层数太大会崩溃
const MAX_DEPTH = 2; // 每个函数的层数不一样，需要修改; 代码重构了一次，暂时忽略这个参数

function hook_func_trace() {
    if (hooked) return;

    const module = Process.findModuleByName("libjiagu.so");
    if (module === null) return;

    const target = module.base.add(de_entry);
	
	console.log("[+] Module: " + module.path);
    console.log("[+] Base: " + module.base);
    console.log("[+] Target: " + target);

    Interceptor.attach(target, {
        onEnter(args) {
			// const mainThread = Process.enumerateThreads()[0];
			// this.tid = mainThread.id;
            this.tid = Process.getCurrentThreadId();

            console.log("[+] func trace ENTER");

            Stalker.follow(this.tid, {
                events: {
                    call: true,
                    ret: true,
                    exec: false,
                    block: false,
                    compile: false
                },

                onReceive(events) {		
					const parsed = Stalker.parse(events);
					
					for (const event of parsed) {
					    const addr = ptr(event[1]);
                        const realAddr = addr.and(ptr("0xfffffffe"));
                        const targetModule = Process.findModuleByAddress(realAddr);
					    const addr2 = ptr(event[2]);
                        const realAddr2 = addr2.and(ptr("0xfffffffe"));
                        const targetModule2 = Process.findModuleByAddress(realAddr2);
						
						if (targetModule !== null && targetModule2 !== null) {
							const offset = realAddr.sub(targetModule.base);
							const offset2 = realAddr2.sub(targetModule2.base);
							if (event[0] === "call" && targetModule.name === "libjiagu.so") {
							/*console.log(event[0] + ": " 
							+ targetModule.name + " + 0x" + offset.toString(16) 
							+ " -> " 
							+ targetModule2.name + " + 0x" + offset2.toString(16));*/
							
							console.log(event[0] + ": " + targetModule2.name + " + 0x" + offset2.toString(16));
							}
						} else {
							console.log(event[0] + " -> " 
							+ event[1] + " -> " 
							+ event[2] + " -> " 
							+ event[3]);
						}
					}
                }
            });

            console.log("[+] Stalker started");
        },

        onLeave(retval) {
            Stalker.unfollow(this.tid);
            Stalker.flush();

            console.log("[+] func trace LEAVE:", retval);
            console.log("[+] Stalker stopped");
        }
    });

    hooked = true;
    console.log("[+] func trace hook installed");
}

const dlopen = Module.findExportByName(null, "dlopen");

Interceptor.attach(dlopen, {
    onEnter(args) {
        this.path = args[0].isNull() ? "" : args[0].readCString();
    },

    onLeave(retval) {
        if (retval.isNull() || hooked) return;

        if (this.path.indexOf("libjiagu.so") !== -1) {
            hook_func_trace();
        }
    }
});

console.log("[+] dlopen hook installed");