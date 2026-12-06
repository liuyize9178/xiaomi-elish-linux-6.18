#!/usr/bin/env python3
"""将早期持久 USB ADB、主线图形栈、纯软 KeyMint/Gatekeeper、固件映射与触控模块打包进 Linux 6.18.32 boot v3 镜像。"""

import argparse
import gzip
import os
import re
import sqlite3
import struct
import sys
import tempfile

BOOT_MAGIC = b"ANDROID!"
BOOT_V3_HEADER_SIZE = 1580
PAGE_SIZE = 4096

DISABLED_419_SERVICES = [
    "adbd",
    # TEE / QSEE / Keymaster / FIDO / SPU / Weaver / 小米专有认证
    "feature_enabler_client",
    "vendor.qseecomd",
    "qseecom-service",
    "qteeconnector-hal-1-0",
    "qseeproxydaemon",
    "esepmdaemon",
    "keymaster-4-0",
    "vendor.keymasterd",
    "gatekeeper-1-0",
    "soter-1-0",
    "tui_comm-1-0",
    "spu_service",
    "eid-1-0",
    "vendor.ssgtzd",
    "vendor.mfidoca",
    "vendor.mlipay-1-1",
    "vendor.tidaservice-1-2",
    "vendor.midevauth",
    "vendor.otrpagent-2-0",
    "mi_ic",
    "mi_ric_init",
    "mi_ric_run",
    "mi_ric_file",
    # 4.19 专有 DSP / QSPM / Per-Mgr / RMT / NeuralNetworks / VPP / 媒体硬解
    "qspmhal",
    "vendor.dspservice",
    "vendor.adsprpcd",
    "vendor.adsprpcd_audiopd",
    "vendor.cdsprpcd",
    "neuralnetworks_hal_service",
    "vendor.vppservice",
    "vendor-qti-media-c2-hal-1-0",
    "vendor.media.omx",
    "vendor.qrtr-ns",
    "vendor.per_mgr",
    "vendor.per_proxy",
    "vendor.rmt_storage",
    "vendor.tftp_server",
    "vendor.mdm_helper",
    "vendor.mdm_launcher",
    # 4.19 专有显示色彩 / 无线投屏 / 相机 / 指纹 / USB Gadget 抢占
    "display-color-hal-1-0",
    "vendor.displayfeature-hal-1-0",
    "displayfeature",
    "qdcmss",
    "dc_cal",
    "wifidisplayhalservice",
    "wfdhdcphalservice",
    "wfdvndservice",
    "vendor.fps_hal",
    "vendor.usb-hal-1-2",
    "iorapd",
    "nativehang-dumpstate",
    # 4.19 SLPI 传感器守护进程 (sscrpcd 由主线 elish618_hexagonrpcd 替代，保留 vendor.sensors-hal-1-0)
    "sensorscal-hal-1-0",
    "vendor.sensors",
    "vendor.sensors.qti",
    "vendor.lowi",
    "citsensor-hal-1-1",
    "vendor.xiaomi.sensor.communicate",
    "touchfeature-hal-1-0",
    "vendor.msm_irqbalance",
    "audioshell_service",
    "dms-hal-2-0",
    "airoha.anld-1-0",
    "vendor.gnss-2-1",
    "vendor.bluetooth-1-0-qti",
    "vendor.wifi_hal_legacy",
    "vendor.ipacm",
    "vendor.ipacm-diag",
    "vendor.netmgrd",
    "vendor.dataqti",
    "vendor.dataadpl",
    "dpmQmiMgr",
    "vendor.cnd",
    "cnss-daemon",
    "vendor.cnss_diag",
    "loc_launcher",
    "ssgqmigd",
    "mlid",
    "vendor.qcrild",
    "vendor.qcrild2",
    "vendor.qcrild3",
    "vendor.ims_rtp_daemon",
    "vendor.imsdatadaemon",
    "vendor.imsqmidaemon",
    "sla-service-hal-1-0",
    "slad",
    "qccvndhalservice",
    "vendor.qcc-trd",
    "millet_monitor",
    "toucheventcheck",
    "vendor.antdtx",
    "vendor.vsimservice",
    # 4.19 专有节点、QSEE 凭据服务与后台持久采样服务（消除应用商店“我的” 12.7s TEE 重试阻塞与触控失败轮询）
    "vendor.mtdservice-1-3",
    "perf-hal-2-2",
    "iop-hal-2-0",
    "iop",
    "perfetto_persistent_sysui_tracing_for_bugreport",
    "perfetto_persistent_sysui_tracing_for_bugreport_mtbf",
]

INIT_RC_CONTENT = (
    "\n".join(
        f"service {svc} /system/bin/true\n    override\n    disabled\n    oneshot\n"
        for svc in DISABLED_419_SERVICES
    )
    + """
on early-init
    chmod 0666 /dev/dma_heap/system
    chmod 0666 /dev/dri/card0
    chmod 0666 /dev/dri/card1
    chmod 0666 /dev/dri/renderD128
    chmod 0666 /sys/class/backlight/ktz8866-backlight/brightness
    chmod 0666 /sys/class/backlight/ktz8866-backlight/bl_power
    start elish618_composer3
    exec u:r:magisk:s0 0 0 -- /system/bin/sh /debug_ramdisk/elish618_early.sh
    start elish618_watchdog

on early-fs
    chmod 0666 /dev/dma_heap/system
    chmod 0666 /dev/dri/card0
    chmod 0666 /dev/dri/card1
    chmod 0666 /dev/dri/renderD128
    chmod 0666 /sys/class/backlight/ktz8866-backlight/brightness
    chmod 0666 /sys/class/backlight/ktz8866-backlight/bl_power
    exec u:r:magisk:s0 0 0 -- /system/bin/sh /debug_ramdisk/elish618_props.sh
    start elish618_keymint
    start elish618_gatekeeper
    start elish618_allocator
    start elish618_composer3

on post-fs
    chmod 0666 /dev/ashmem
    chmod 0666 /dev/dma_heap/system
    chmod 0666 /dev/dri/card0
    chmod 0666 /dev/dri/card1
    chmod 0666 /dev/dri/renderD128
    chmod 0666 /sys/class/backlight/ktz8866-backlight/brightness
    chmod 0666 /sys/class/backlight/ktz8866-backlight/bl_power
    exec u:r:magisk:s0 0 0 -- /system/bin/sh /debug_ramdisk/elish618_props.sh --post-fs
    start elish618_allocator
    start elish618_composer3
    start elish618_bluetooth
    start elish618_adb

on property:bpf.progs_loaded=1
    exec u:r:magisk:s0 0 0 -- /debug_ramdisk/elish618_gpumem_bpf

on post-fs-data
    exec u:r:magisk:s0 0 0 -- /system/bin/sh /debug_ramdisk/elish618_postfsdata.sh

on load_persist_props_action
    exec u:r:magisk:s0 0 0 -- /system/bin/sh /debug_ramdisk/elish618_props.sh

on boot
    chmod 0666 /dev/ashmem
    chmod 0666 /dev/dma_heap/system
    chmod 0666 /dev/dri/card0
    chmod 0666 /dev/dri/card1
    chmod 0666 /dev/dri/renderD128
    chmod 0666 /dev/media0
    chmod 0666 /dev/media1
    chmod 0666 /dev/video0
    chmod 0666 /dev/video1
    chmod 0666 /dev/video2
    chmod 0666 /dev/video3
    exec u:r:magisk:s0 0 0 -- /debug_ramdisk/elish618_gpumem_bpf

on shutdown
    write /config/usb_gadget/g1/UDC ""

service vendor.camera-provider-2-4 /system/bin/sh /debug_ramdisk/elish618_cam.sh
    override
    interface android.hardware.camera.provider@2.4::ICameraProvider legacy/0
    class hal
    user cameraserver
    group audio camera input drmrpc system graphics oem_2907
    ioprio rt 4
    capabilities SYS_NICE
    seclabel u:r:magisk:s0

service elish618_keymint /system/bin/sh /debug_ramdisk/elish618_keymint.sh
    class early_hal
    user root
    group root
    seclabel u:r:magisk:s0

service elish618_gatekeeper /debug_ramdisk/elish618_gatekeeper
    class early_hal
    user root
    group root
    seclabel u:r:magisk:s0
    onrestart restart gatekeeperd

service elish618_allocator /debug_ramdisk/elish618_allocator
    class hal animation
    user root
    group root graphics
    seclabel u:r:magisk:s0
    onrestart restart surfaceflinger

service elish618_composer3 /debug_ramdisk/elish618_composer3
    class hal animation
    user root
    group root graphics
    seclabel u:r:magisk:s0
    onrestart restart surfaceflinger

service elish618_bluetooth /debug_ramdisk/elish618_bluetooth
    class hal
    user root
    group root bluetooth net_bt_admin
    seclabel u:r:magisk:s0

service elish618_adb /system/bin/sh /debug_ramdisk/elish618_adb.sh
    class main
    user root
    group root
    seclabel u:r:magisk:s0
    oneshot

service elish618_watchdog /system/bin/sh /debug_ramdisk/elish618_watchdog.sh
    user root
    group root
    seclabel u:r:magisk:s0
    oneshot
"""
)

# early-init 无人值守 USB 防失联看门狗：若 UDC 未在 90s 内被宿主枚举或断连超 60s，立即强制退回 Fastboot
WATCHDOG_SH_CONTENT = r"""#!/system/bin/sh
logk() { echo "elish618_wdog: $*" > /dev/kmsg 2>/dev/null; }

case "$(uname -r)" in
  6.*) ;;
  *) exit 0 ;;
esac

trigger_fastboot() {
  logk "CRITICAL: $1 -> forcing reboot to bootloader!"
  sync
  /system/bin/reboot bootloader 2>/dev/null || setprop sys.powerctl reboot,bootloader 2>/dev/null || true
  sleep 3
  echo 1 > /proc/sys/kernel/sysrq 2>/dev/null || true
  echo b > /proc/sysrq-trigger 2>/dev/null || true
}

is_usb_configured() {
  for st in /sys/class/udc/*/state; do
    if [ -f "$st" ] && [ "$(cat "$st" 2>/dev/null)" = "configured" ]; then
      return 0
    fi
  done
  return 1
}

logk "started unattended USB failsafe watchdog"
waited=0
while [ $waited -lt 90 ]; do
  if is_usb_configured; then
    logk "USB configured confirmed at +${waited}s"
    break
  fi
  sleep 2
  waited=$((waited + 2))
done

if ! is_usb_configured && [ ! -f /dev/elish618_wdog_pause ]; then
  trigger_fastboot "USB never reached configured state within 90s"
  exit 0
fi

lost=0
while true; do
  sleep 3
  if [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    logk "sys.boot_completed=1 confirmed; exiting boot-only USB failsafe watchdog so unplugged tablet use never reboots"
    exit 0
  fi
  if [ -f /dev/elish618_wdog_pause ]; then
    lost=0
    continue
  fi
  if is_usb_configured; then
    lost=0
  else
    lost=$((lost + 3))
    if [ $lost -ge 60 ]; then
      trigger_fastboot "USB stayed unconfigured for ${lost}s before boot completed"
      exit 0
    fi
  fi
done
"""

# early-init 同步脚本：在 servicemanager/SurfaceFlinger 启动前以内存覆盖部署 KeyMint V5 与主线图形栈（零修改原厂分区）
EARLY_SH_CONTENT = r"""#!/system/bin/sh
logk() { echo "elish618_early: $*" > /dev/kmsg 2>/dev/null; }

case "$(uname -r)" in
  6.*) ;;
  *) exit 0 ;;
esac

echo 0 > /sys/fs/selinux/enforce 2>/dev/null || setenforce 0 2>/dev/null || true

# 挂载 tracefs 供 SurfaceFlinger / libhwui / SystemUI 帧调度无锁打点，消除打开失败的系统调用开销
mkdir -p /sys/kernel/tracing 2>/dev/null || true
if ! mount | grep -q " /sys/kernel/tracing "; then
  mount -t tracefs tracefs /sys/kernel/tracing 2>/dev/null || true
fi
chmod 0755 /sys/kernel/tracing 2>/dev/null || true
chmod 0666 /sys/kernel/tracing/trace_marker 2>/dev/null || true

# 0. 在 early-init 即刻加载主线 /dev/ashmem 模块，确保 zygote / Chromium / WebView 渲染器启动前原生共享内存就绪
if [ -f /debug_ramdisk/ashmem_linux.ko ] && [ ! -e /dev/ashmem ]; then
  insmod /debug_ramdisk/ashmem_linux.ko 2>/dev/kmsg && logk "loaded ashmem_linux.ko (/dev/ashmem)" || logk "insmod ashmem_linux.ko failed"
  chmod 0666 /dev/ashmem 2>/dev/null || true
fi

# 1. KeyMint V5 + Gatekeeper V1 主 manifest 覆盖
if [ -f /debug_ramdisk/vendor_manifest_618.xml ] && [ -f /vendor/etc/vintf/manifest.xml ]; then
  if mount -o bind /debug_ramdisk/vendor_manifest_618.xml /vendor/etc/vintf/manifest.xml 2>/dev/kmsg; then
    logk "bind-mounted AIDL KeyMint V5 + Gatekeeper V1 manifest"
  fi
fi

# 2. 图形栈 VINTF 清单覆盖（声明原生 AIMapper V5 + AIDL IAllocator V2 + AIDL IComposer3 V3）
if [ -f /debug_ramdisk/vintf_mapper5_618.xml ] && [ -f /vendor/etc/vintf/manifest/android.hardware.graphics.mapper-impl-qti-display.xml ]; then
  mount -o bind /debug_ramdisk/vintf_mapper5_618.xml /vendor/etc/vintf/manifest/android.hardware.graphics.mapper-impl-qti-display.xml 2>/dev/kmsg && \
    logk "bind-mounted native AIMapper V5 (elish618) manifest"
fi
if [ -f /debug_ramdisk/vintf_allocator_618.xml ] && [ -f /vendor/etc/vintf/manifest/vendor.qti.hardware.display.allocator-service.xml ]; then
  mount -o bind /debug_ramdisk/vintf_allocator_618.xml /vendor/etc/vintf/manifest/vendor.qti.hardware.display.allocator-service.xml 2>/dev/kmsg && \
    logk "bind-mounted AIDL IAllocator V2 manifest"
fi
if [ -f /debug_ramdisk/vintf_composer3_618.xml ] && [ -f /vendor/etc/vintf/manifest/vendor.qti.hardware.display.composer-service.xml ]; then
  mount -o bind /debug_ramdisk/vintf_composer3_618.xml /vendor/etc/vintf/manifest/vendor.qti.hardware.display.composer-service.xml 2>/dev/kmsg && \
    logk "bind-mounted AIDL IComposer3 V3 manifest"
fi

# 3. 图形 HAL 二进制覆盖（兼容任何按原厂路径拉起的触发器）
if [ -x /debug_ramdisk/elish618_allocator ] && [ -f /vendor/bin/hw/vendor.qti.hardware.display.allocator-service ]; then
  mount -o bind /debug_ramdisk/elish618_allocator /vendor/bin/hw/vendor.qti.hardware.display.allocator-service 2>/dev/kmsg && \
    logk "bind-mounted elish618_allocator"
fi
if [ -x /debug_ramdisk/elish618_composer3 ] && [ -f /vendor/bin/hw/vendor.qti.hardware.display.composer-service ]; then
  mount -o bind /debug_ramdisk/elish618_composer3 /vendor/bin/hw/vendor.qti.hardware.display.composer-service 2>/dev/kmsg && \
    logk "bind-mounted elish618_composer3"
fi

# 4. 通过内存 overlayfs 将 Turnip Vulkan 与 32/64 位 mapper.elish618.so 注入 /vendor/lib[64]/hw
# 注意：early-init 下 umask=0077，必须显式 chmod 0755 否则非 root 进程 (uid=1000) 无法遍历目录
umask 022
mkdir -p /dev/elish618_ov
mount -t tmpfs -o mode=0755 tmpfs /dev/elish618_ov 2>/dev/kmsg || true
mkdir -p /dev/elish618_ov/hw64_u /dev/elish618_ov/hw64_w /dev/elish618_ov/hw32_u /dev/elish618_ov/hw32_w
chmod 0755 /dev/elish618_ov /dev/elish618_ov/hw64_u /dev/elish618_ov/hw64_w /dev/elish618_ov/hw32_u /dev/elish618_ov/hw32_w

# 屏蔽已停用 4.19 专有 HAL 的独立 VINTF 片段，防止 SystemServer / hwservicemanager 阻塞等待
echo '<manifest version="1.0" type="device"/>' > /dev/elish618_ov/empty_vintf.xml
chmod 0644 /dev/elish618_ov/empty_vintf.xml
echo '<permissions/>' > /dev/elish618_ov/empty_perms.xml
chmod 0644 /dev/elish618_ov/empty_perms.xml

# 屏蔽无主线驱动的指纹 feature XML，根除 SystemServer FingerprintService 500次/秒异常重试风暴 (207% CPU)
for pf in \
  /vendor/etc/permissions/android.hardware.fingerprint.xml \
  /vendor/etc/permissions/com.fingerprints.extension.xml \
  /vendor/etc/permissions/qti_fingerprint_interface.xml; do
  [ -f "$pf" ] && mount -o bind /dev/elish618_ov/empty_perms.xml "$pf" 2>/dev/kmsg || true
done

# 提供独立退出码 0 的空脚本（避免绑定 toybox 符号链接 /system/bin/true 时因 argv[0]=flags_health_check 退出 127）
printf '#!/system/bin/sh\nexit 0\n' > /dev/elish618_ov/noop.sh
chmod 0755 /dev/elish618_ov/noop.sh
if [ -f /system/bin/flags_health_check ]; then
  mount -o bind /dev/elish618_ov/noop.sh /system/bin/flags_health_check 2>/dev/kmsg && \
    logk "bind-mounted noop.sh onto /system/bin/flags_health_check"
fi

for vf in \
  /vendor/etc/vintf/manifest/*fingerprint*.xml \
  /vendor/etc/vintf/manifest/*fpc*.xml \
  /vendor/etc/vintf/manifest/*neuralnetworks*.xml \
  /vendor/etc/vintf/manifest/*gnss*.xml \
  /vendor/etc/vintf/manifest/*usb*.xml \
  /vendor/etc/vintf/manifest/*c2*.xml \
  /vendor/etc/vintf/manifest/*dolby*.xml \
  /vendor/etc/vintf/manifest/android.hardware.wifi@1.0-service.xml \
  /vendor/etc/vintf/manifest/*cit*.xml \
  /vendor/etc/vintf/manifest/*mfidoca*.xml \
  /vendor/etc/vintf/manifest/*midevauth*.xml \
  /vendor/etc/vintf/manifest/*mlipay*.xml \
  /vendor/etc/vintf/manifest/*mtdservice*.xml \
  /vendor/etc/vintf/manifest/*otrpagent*.xml \
  /vendor/etc/vintf/manifest/*tidaservice*.xml \
  /vendor/etc/vintf/manifest/*eid*.xml \
  /vendor/etc/vintf/manifest/*antdtx*.xml \
  /vendor/etc/vintf/manifest/*vsimapp*.xml \
  /vendor/etc/vintf/manifest/*sensor.communicate*.xml \
  /vendor/etc/vintf/manifest/*tetheroffload*.xml; do
  [ -f "$vf" ] && mount -o bind /dev/elish618_ov/empty_vintf.xml "$vf" 2>/dev/kmsg || true
done

if [ -f /debug_ramdisk/vulkan.adreno.so ]; then
  cp /debug_ramdisk/vulkan.adreno.so /dev/elish618_ov/hw64_u/vulkan.adreno.so
  chmod 0644 /dev/elish618_ov/hw64_u/vulkan.adreno.so
fi
if [ -f /debug_ramdisk/mapper64.elish618.so ]; then
  cp /debug_ramdisk/mapper64.elish618.so /dev/elish618_ov/hw64_u/mapper.elish618.so
  chmod 0644 /dev/elish618_ov/hw64_u/mapper.elish618.so
fi
if [ -f /debug_ramdisk/mapper32.elish618.so ]; then
  cp /debug_ramdisk/mapper32.elish618.so /dev/elish618_ov/hw32_u/mapper.elish618.so
  chmod 0644 /dev/elish618_ov/hw32_u/mapper.elish618.so
fi
if [ -f /debug_ramdisk/camera.qcom.so ]; then
  cp /debug_ramdisk/camera.qcom.so /dev/elish618_ov/hw64_u/camera.qcom.so
  chmod 0644 /dev/elish618_ov/hw64_u/camera.qcom.so
  chcon u:object_r:vendor_file:s0 /dev/elish618_ov/hw64_u/camera.qcom.so 2>/dev/null || true
fi

# 部署主线 QDSP6 + 8x CS35L41 + VA-Macro DMIC 的 32/64 位 ALSA Audio Primary HAL (audio.primary.kona.so)
if [ -f /debug_ramdisk/audio32.primary.kona.so ]; then
  cp /debug_ramdisk/audio32.primary.kona.so /dev/elish618_ov/hw32_u/audio.primary.kona.so
  chmod 0644 /dev/elish618_ov/hw32_u/audio.primary.kona.so
  chcon u:object_r:vendor_file:s0 /dev/elish618_ov/hw32_u/audio.primary.kona.so 2>/dev/null || true
elif [ -f /vendor/lib/hw/audio.primary.default.so ]; then
  cp /vendor/lib/hw/audio.primary.default.so /dev/elish618_ov/hw32_u/audio.primary.kona.so
  chmod 0644 /dev/elish618_ov/hw32_u/audio.primary.kona.so
fi
if [ -f /debug_ramdisk/audio64.primary.kona.so ]; then
  cp /debug_ramdisk/audio64.primary.kona.so /dev/elish618_ov/hw64_u/audio.primary.kona.so
  chmod 0644 /dev/elish618_ov/hw64_u/audio.primary.kona.so
  chcon u:object_r:vendor_file:s0 /dev/elish618_ov/hw64_u/audio.primary.kona.so 2>/dev/null || true
elif [ -f /vendor/lib64/hw/audio.primary.default.so ]; then
  cp /vendor/lib64/hw/audio.primary.default.so /dev/elish618_ov/hw64_u/audio.primary.kona.so
  chmod 0644 /dev/elish618_ov/hw64_u/audio.primary.kona.so
fi

if mount -t overlay overlay -o lowerdir=/vendor/lib64/hw,upperdir=/dev/elish618_ov/hw64_u,workdir=/dev/elish618_ov/hw64_w /vendor/lib64/hw 2>/dev/kmsg; then
  chmod 0755 /vendor/lib64/hw
  logk "overlayfs mounted /vendor/lib64/hw (Turnip + mapper.elish618.so, mode 0755)"
else
  logk "overlayfs /vendor/lib64/hw failed, falling back to bind-mount"
  [ -f /debug_ramdisk/vulkan.adreno.so ] && mount -o bind /debug_ramdisk/vulkan.adreno.so /vendor/lib64/hw/vulkan.adreno.so 2>/dev/kmsg
fi

if mount -t overlay overlay -o lowerdir=/vendor/lib/hw,upperdir=/dev/elish618_ov/hw32_u,workdir=/dev/elish618_ov/hw32_w /vendor/lib/hw 2>/dev/kmsg; then
  chmod 0755 /vendor/lib/hw
  logk "overlayfs mounted /vendor/lib/hw (32-bit mapper.elish618.so, mode 0755)"
fi

# 4.5. 在 zygote64 启动前挂载 GLESv2/v3 着色器属性垫片（修正 MIUIWeather 未指定 layout(location) 的夜空 2x2 象限错位）
# 注意：/system/lib64/drm 是 Bionic default 命名空间首个允许路径，原厂 libGLESv2_orig.so 放入此处才对普通非 debuggable 应用可见
if [ -f /debug_ramdisk/libGLESv2.so ] && [ -f /debug_ramdisk/libGLESv3.so ] && [ -f /system/lib64/libGLESv2.so ]; then
  mkdir -p /dev/elish618_ov/drm64_u /dev/elish618_ov/drm64_w /dev/elish618_ov/gles64
  chmod 0755 /dev/elish618_ov/drm64_u /dev/elish618_ov/drm64_w /dev/elish618_ov/gles64
  cp /system/lib64/libGLESv2.so /dev/elish618_ov/drm64_u/libGLESv2_orig.so
  chmod 0644 /dev/elish618_ov/drm64_u/libGLESv2_orig.so
  chcon u:object_r:system_lib_file:s0 /dev/elish618_ov/drm64_u/libGLESv2_orig.so 2>/dev/null || true
  if [ -f /debug_ramdisk/libcameraopt_jni.so ] && [ -f /system_ext/lib64/libcameraopt_jni.so ]; then
    cp /system_ext/lib64/libcameraopt_jni.so /dev/elish618_ov/drm64_u/libcameraopt_jni_orig.so
    chmod 0644 /dev/elish618_ov/drm64_u/libcameraopt_jni_orig.so
    chcon u:object_r:system_lib_file:s0 /dev/elish618_ov/drm64_u/libcameraopt_jni_orig.so 2>/dev/null || true
  fi
  if mount -t overlay overlay -o lowerdir=/system/lib64/drm,upperdir=/dev/elish618_ov/drm64_u,workdir=/dev/elish618_ov/drm64_w /system/lib64/drm 2>/dev/kmsg; then
    chmod 0755 /system/lib64/drm
    cp /debug_ramdisk/libGLESv2.so /dev/elish618_ov/gles64/libGLESv2.so
    cp /debug_ramdisk/libGLESv3.so /dev/elish618_ov/gles64/libGLESv3.so
    chmod 0644 /dev/elish618_ov/gles64/libGLESv2.so /dev/elish618_ov/gles64/libGLESv3.so
    chcon u:object_r:system_lib_file:s0 /dev/elish618_ov/gles64/libGLESv2.so /dev/elish618_ov/gles64/libGLESv3.so 2>/dev/null || true
    mount -o bind /dev/elish618_ov/gles64/libGLESv2.so /system/lib64/libGLESv2.so 2>/dev/kmsg
    mount -o bind /dev/elish618_ov/gles64/libGLESv3.so /system/lib64/libGLESv3.so 2>/dev/kmsg
    if [ -f /debug_ramdisk/libcameraopt_jni.so ] && [ -f /system_ext/lib64/libcameraopt_jni.so ]; then
      cp /debug_ramdisk/libcameraopt_jni.so /dev/elish618_ov/gles64/libcameraopt_jni.so
      chmod 0644 /dev/elish618_ov/gles64/libcameraopt_jni.so
      chcon u:object_r:system_lib_file:s0 /dev/elish618_ov/gles64/libcameraopt_jni.so 2>/dev/null || true
      mount -o bind /dev/elish618_ov/gles64/libcameraopt_jni.so /system_ext/lib64/libcameraopt_jni.so 2>/dev/kmsg
    fi
    logk "mounted GLESv2/v3 attribute shim + cameraopt shim (/system/lib64/drm)"
  fi
fi

# 4.6. 在 zygote64/netd 启动前修补并挂载 libhwui.so 与 liboemnetdimpl.so 内存副本（恢复毛玻璃卡片背景并永久旁路 tc_limiter 后台丢包限速）
if [ -x /debug_ramdisk/elish618_gpumem_bpf ] && [ -f /system/lib64/libhwui.so ]; then
  if /debug_ramdisk/elish618_gpumem_bpf --patch-hwui /system/lib64/libhwui.so /dev/elish618_ov/libhwui.so 2>/dev/kmsg; then
    chmod 0644 /dev/elish618_ov/libhwui.so
    chcon u:object_r:system_lib_file:s0 /dev/elish618_ov/libhwui.so 2>/dev/null || true
    mount -o bind /dev/elish618_ov/libhwui.so /system/lib64/libhwui.so 2>/dev/kmsg && \
      logk "patched and bind-mounted /system/lib64/libhwui.so (blur card fallback)"
  else
    logk "skipped libhwui.so patch (signature mismatch)"
  fi
fi
if [ -x /debug_ramdisk/elish618_gpumem_bpf ] && [ -f /system_ext/lib64/liboemnetdimpl.so ]; then
  if /debug_ramdisk/elish618_gpumem_bpf --patch-oemnetd /system_ext/lib64/liboemnetdimpl.so /dev/elish618_ov/liboemnetdimpl.so 2>/dev/kmsg; then
    chmod 0644 /dev/elish618_ov/liboemnetdimpl.so
    chcon u:object_r:system_lib_file:s0 /dev/elish618_ov/liboemnetdimpl.so 2>/dev/null || true
    mount -o bind /dev/elish618_ov/liboemnetdimpl.so /system_ext/lib64/liboemnetdimpl.so 2>/dev/kmsg && \
      logk "patched and bind-mounted /system_ext/lib64/liboemnetdimpl.so (tc_limiter permanently disabled)"
  else
    logk "skipped liboemnetdimpl.so patch (signature mismatch)"
  fi
fi

# 提前抬高 kswapd 空闲页水位（64MB 基线 + 3% 异步回收窗口），根除 49MB 三缓冲 Gralloc 分配落入 3s 同步直接回收导致的返回卡顿
echo 0 > /proc/sys/vm/watermark_boost_factor 2>/dev/null || true
echo 65536 > /proc/sys/vm/min_free_kbytes 2>/dev/null || true
echo 300 > /proc/sys/vm/watermark_scale_factor 2>/dev/null || true
# 持有内核防深睡锁并关闭 USB 控制器自动挂起：息屏时由 composer3/nt36523 关闭屏幕 CRTC、背光与触控中断，防止 SoC 进入未适配的 mem 深睡导致睡死或 USB 断连
echo elish618_nosuspend > /sys/power/wake_lock 2>/dev/null || true
for udev in /sys/bus/platform/devices/*a600000*/power/control /sys/class/udc/*/device/power/control; do
  [ -f "$udev" ] && echo on > "$udev" 2>/dev/null || true
done
chmod 0666 /dev/media* /dev/video* /dev/v4l-subdev* /dev/snd/* /sys/class/leds/*/brightness /sys/class/leds/*/max_brightness 2>/dev/null || true

# 5. 设置主线 ANGLE + Turnip Vulkan 图形属性与 CCodec 录像输入平面兼容属性
if [ -x /debug_ramdisk/resetprop ]; then
  /debug_ramdisk/resetprop debug.stagefright.c2inputsurface -1 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hardware.egl angle 2>/dev/null || true
  /debug_ramdisk/resetprop persist.graphics.egl angle 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hardware.vulkan adreno 2>/dev/null || true
  /debug_ramdisk/resetprop debug.angle.feature_overrides_disabled supportsSwapchainMaintenance1 2>/dev/null || true
  /debug_ramdisk/resetprop debug.angle.feature_overrides_enabled forceInitShaderVariables 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.nobootanimation 0 2>/dev/null || true
  /debug_ramdisk/resetprop debug.renderengine.backend skiavkthreaded 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hwui.use_vulkan true 2>/dev/null || true
  /debug_ramdisk/resetprop vendor.gralloc.disable_ubwc 1 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.has_HDR_display false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.protected_contents false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.use_color_management false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.use_content_detection_for_refresh_rate false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.enable_frame_rate_override false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.set_touch_timer_ms 0 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.set_idle_timer_ms 0 2>/dev/null || true
  /debug_ramdisk/resetprop vendor.display.enable_optimize_refresh 0 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.smartpower.limit.normal.max.refresh.rate.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.enable_advanced_sf_phase_offset 0 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.enable_gl_backpressure 0 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.disable_backpressure 1 2>/dev/null || true
  # 移除原厂 4.19 跨周期相位偏移并将 SF 流水线合成预算设为 10.5ms，使多任务卡片与横屏 ROT_270 稳定满帧 120Hz
  /debug_ramdisk/resetprop --delete debug.sf.high_fps_early_gl_phase_offset_ns 2>/dev/null || true
  /debug_ramdisk/resetprop --delete debug.sf.high_fps_early_phase_offset_ns 2>/dev/null || true
  /debug_ramdisk/resetprop --delete debug.sf.high_fps_late_app_phase_offset_ns 2>/dev/null || true
  /debug_ramdisk/resetprop --delete debug.sf.high_fps_late_sf_phase_offset_ns 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.use_phase_offsets_as_durations 1 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.late.sf.duration 10500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.early.sf.duration 10500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.earlyGl.sf.duration 10500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.late.app.duration 13500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.early.app.duration 13500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.earlyGl.app.duration 13500000 2>/dev/null || true
  /debug_ramdisk/resetprop ro.vendor.display.default_fps 120 2>/dev/null || true
  /debug_ramdisk/resetprop ro.vendor.dfps.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.vendor.smart_dfps.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.vendor.dfps.level 120 2>/dev/null || true
  # 启用 SkiaVk Kawase 实时毛玻璃、柔光玻璃材质 (bionic_material + BloomStroke) 与澎湃桌面 SfAnim，仅关闭 4.19 专有 qcom_blur
  /debug_ramdisk/resetprop ro.surface_flinger.supports_background_blur 1 2>/dev/null || true
  /debug_ramdisk/resetprop debug.renderengine.blur_algorithm kawase 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_blur_supported true 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_blur_status_default true 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_blur_setting 1 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_SFAnimation_refreshRate 66 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.sf.hwblur.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_qcom_blur false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.bionic_material_supported true 2>/dev/null || true
  /debug_ramdisk/resetprop --delete persist.sys.sf.dynamic.log 2>/dev/null || true
  /debug_ramdisk/resetprop --delete persist.debug.dfx_blur_log 2>/dev/null || true
  # 锁定控制中心快速单通 120Hz 实时背景模糊并关闭低端动画 (LowEndItemHolderAnimator) 与 RenderNode 裁剪，使磁贴视图与图标常驻预热
  /debug_ramdisk/resetprop debug.sysui.screenshot_blur 1 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computility.cpulevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computility.gpulevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computilityV2.cpulevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computilityV2.gpulevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computilityV2.devicelevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.trim_rendernode.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.trim_rendernode_check.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hwui.texture_cache_flushrate 0.0 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hwui.texture_cache_size 144 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hwui.layer_cache_size 96 2>/dev/null || true
  /debug_ramdisk/resetprop persist.miui.home_sf_anim true 2>/dev/null || true
  /debug_ramdisk/resetprop ro.launcher.blur.appLaunch 1 2>/dev/null || true
  /debug_ramdisk/resetprop ro.vendor.qspm.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.miui_scout_enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.stability.scout.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.stability.litescout.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.stability.scout.check_frozen false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.sysrqOnAnr_D_state false 2>/dev/null || true
  if [ -e /dev/ashmem ]; then
    /debug_ramdisk/resetprop sys.use_memfd false 2>/dev/null || true
    /debug_ramdisk/resetprop persist.sys.use_memfd false 2>/dev/null || true
  else
    /debug_ramdisk/resetprop sys.use_memfd 1 2>/dev/null || true
    /debug_ramdisk/resetprop persist.sys.use_memfd true 2>/dev/null || true
  fi
  logk "applied ANGLE + Turnip Vulkan 120Hz graphics properties"
fi
"""

# early-fs 服务脚本：等待 binder 与 servicemanager 就绪后常驻运行纯软 KeyMint V5
KEYMINT_SH_CONTENT = r"""#!/system/bin/sh
logk() { echo "elish618_km: $*" > /dev/kmsg 2>/dev/null; }

case "$(uname -r)" in
  6.*) ;;
  *) exit 0 ;;
esac

echo 0 > /sys/fs/selinux/enforce 2>/dev/null || true

i=0
while [ $i -lt 50 ]; do
  [ -e /dev/binderfs/binder ] && [ "$(getprop servicemanager.ready 2>/dev/null)" != "false" ] && break
  sleep 0.1
  i=$((i + 1))
done
sleep 0.3

logk "starting elish618_keymint (AIDL KeyMint V5 software HAL)"
exec /debug_ramdisk/elish618_keymint >/dev/kmsg 2>&1
"""

# class hal 服务脚本：在同 SELinux 域 (AT_SECURE=0) 下以 LD_PRELOAD 桥接 HandleImporter 并启动主线相机 HAL3
CAM_SH_CONTENT = r"""#!/system/bin/sh
case "$(uname -r)" in
  6.*) ;;
  *) exit 0 ;;
esac
export LD_PRELOAD=/vendor/lib64/hw/camera.qcom.so
exec /vendor/bin/hw/android.hardware.camera.provider@2.4-service_64
"""

# post-fs 脚本：挂载主线固件映射、加载 NT36523 电容触控模块、拉起无污染 adbd_elish 并守护 UDC
ADB_SH_CONTENT = r"""#!/system/bin/sh
logk() { echo "elish618_adb: $*" > /dev/kmsg 2>/dev/null; }
logk "starting post-fs firmware/touch/ADB setup on $(uname -r)"

case "$(uname -r)" in
  6.*) ;;
  *) logk "non-6.x kernel, skipping"; exit 0 ;;
esac

echo 0 > /sys/fs/selinux/enforce 2>/dev/null || setenforce 0 2>/dev/null || true

# 0. 阻断 flags_health_check 因 4.19 残余服务退出卸载非 bootstrap APEX 或触发回滚重启
if [ -f /system/bin/flags_health_check ] && [ -x /dev/elish618_ov/noop.sh ] && ! mount | grep -q " /system/bin/flags_health_check "; then
  mount -o bind /dev/elish618_ov/noop.sh /system/bin/flags_health_check 2>/dev/kmsg && \
    logk "bind-mounted noop.sh onto /system/bin/flags_health_check"
fi
chmod 0666 /dev/dma_heap/system /dev/dri/card0 /dev/dri/card1 /dev/dri/renderD128 /dev/uinput /dev/uhid 2>/dev/null || true

# 1. 构建主线 Linux 6.18 固件映射目录 (/dev/elish618_fw)
umask 022
mkdir -p /dev/elish618_fw/novatek /dev/elish618_fw/qcom/sm8250/xiaomi/elish /dev/elish618_fw/ath11k/QCA6390/hw2.0 /dev/elish618_fw/qca
echo -n "/dev/elish618_fw" > /sys/module/firmware_class/parameters/path 2>/dev/null || true

# 映射 Novatek NT36523 触控 + 手写笔固件（优先使用从原厂 4.19 boot.img .builtin_fw 提取进 ramdisk 的固件）
if [ -f /debug_ramdisk/nt36523-csot.bin ]; then
  ln -sf /debug_ramdisk/nt36523-csot.bin /dev/elish618_fw/novatek/nt36523-csot.bin
  ln -sf /debug_ramdisk/nt36523-csot.bin /dev/elish618_fw/novatek/nt36523.bin
fi
if [ -f /debug_ramdisk/nt36523-boe.bin ]; then
  ln -sf /debug_ramdisk/nt36523-boe.bin /dev/elish618_fw/novatek/nt36523-boe.bin
fi
for fwdir in /vendor/firmware /vendor/etc/firmware; do
  if [ -f "$fwdir/novatek_nt36523_k81_fw01_pen.bin" ]; then
    ln -sf "$fwdir/novatek_nt36523_k81_fw01_pen.bin" /dev/elish618_fw/novatek/nt36523-csot.bin
    ln -sf "$fwdir/novatek_nt36523_k81_fw01_pen.bin" /dev/elish618_fw/novatek/nt36523.bin
  elif [ -f "$fwdir/novatek_nt36523_k81a_fw01_pen.bin" ] && [ ! -e /dev/elish618_fw/novatek/nt36523-csot.bin ]; then
    ln -sf "$fwdir/novatek_nt36523_k81a_fw01_pen.bin" /dev/elish618_fw/novatek/nt36523-csot.bin
    ln -sf "$fwdir/novatek_nt36523_k81a_fw01_pen.bin" /dev/elish618_fw/novatek/nt36523.bin
  fi
  if [ -f "$fwdir/novatek_nt36523_k81a_fw02_pen.bin" ] && [ ! -e /dev/elish618_fw/novatek/nt36523-boe.bin ]; then
    ln -sf "$fwdir/novatek_nt36523_k81a_fw02_pen.bin" /dev/elish618_fw/novatek/nt36523-boe.bin
  fi
done

# 映射高通 ADSP / CDSP / SLPI 分段固件并唤醒远程处理器（电池管理 / GLINK / 传感器）
if [ -d /vendor/firmware_mnt/image ]; then
  for dsp in adsp cdsp slpi venus; do
    if [ -f "/vendor/firmware_mnt/image/${dsp}.mdt" ]; then
      ln -sf "/vendor/firmware_mnt/image/${dsp}.mdt" "/dev/elish618_fw/qcom/sm8250/xiaomi/elish/${dsp}.mbn"
      for seg in /vendor/firmware_mnt/image/${dsp}.*; do
        [ -f "$seg" ] && ln -sf "$seg" "/dev/elish618_fw/qcom/sm8250/xiaomi/elish/$(basename "$seg")"
      done
    fi
  done
  if [ -d /vendor/firmware_mnt/image/qca6390 ]; then
    [ -f /vendor/firmware_mnt/image/qca6390/amss20.bin ] && \
      ln -sf /vendor/firmware_mnt/image/qca6390/amss20.bin /dev/elish618_fw/ath11k/QCA6390/hw2.0/amss.bin
    [ -f /vendor/firmware_mnt/image/qca6390/m3.bin ] && \
      ln -sf /vendor/firmware_mnt/image/qca6390/m3.bin /dev/elish618_fw/ath11k/QCA6390/hw2.0/m3.bin
    # elish 硬件认证型号为 M2105K81AC (代号 k81a)，必须优先使用 bd_k81a.elf 而非平板 5 标准版 bd_k81.elf
    if [ -f /vendor/firmware_mnt/image/qca6390/bd_k81a.elf ]; then
      ln -sf /vendor/firmware_mnt/image/qca6390/bd_k81a.elf /dev/elish618_fw/ath11k/QCA6390/hw2.0/board.bin
    elif [ -f /vendor/firmware_mnt/image/qca6390/bd_k81.elf ]; then
      ln -sf /vendor/firmware_mnt/image/qca6390/bd_k81.elf /dev/elish618_fw/ath11k/QCA6390/hw2.0/board.bin
    fi
    [ -f /vendor/firmware_mnt/image/qca6390/regdb.bin ] && \
      ln -sf /vendor/firmware_mnt/image/qca6390/regdb.bin /dev/elish618_fw/ath11k/QCA6390/hw2.0/regdb.bin
  fi
fi
if [ -d /vendor/bt_firmware/image ]; then
  for bf in /vendor/bt_firmware/image/*; do
    [ -f "$bf" ] && ln -sf "$bf" "/dev/elish618_fw/qca/$(basename "$bf")"
  done
fi

# 异步加载主线高通 Venus V4L2 硬件视频编解码模块 (/dev/video32 解码 + /dev/video33 编码)
(
  for vko in v4l2-mem2mem.ko videobuf2-dma-contig.ko venus-core.ko venus-dec.ko venus-enc.ko; do
    if [ -f "/debug_ramdisk/${vko}" ]; then
      insmod "/debug_ramdisk/${vko}" 2>/dev/kmsg && logk "loaded ${vko}" || logk "insmod ${vko} failed"
    fi
  done
  chmod 0666 /dev/video* /dev/media* /dev/v4l-subdev* 2>/dev/null || true
) &

# 关闭 QCA6390 主线 ath11k 损坏的硬件 TX 校验和卸载（避免带 SACK/Timestamp 选项的 TCP 头校验和错误导致下载跌至数十 KB/s），关闭省电并开启多核 RPS 分流
# 注意：/system/bin/iw 与 /system/bin/ethtool 均依赖 /apex/com.android.runtime，必须通过 nsenter -t 1 -m 进入运行时命名空间执行
run_iw() {
  /system/bin/nsenter -t 1 -m -- /system/bin/iw "$@" 2>/dev/null || /system/bin/iw "$@" 2>/dev/null
}

tune_wifi_netdev() {
  nd="$1"
  [ -d "/sys/class/net/$nd" ] || return 0
  run_iw dev "$nd" set power_save off || true
  if /system/bin/nsenter -t 1 -m -- /system/bin/ethtool -K "$nd" tx off >/dev/null 2>&1; then
    for rq in "/sys/class/net/$nd/queues/rx-"*/rps_cpus; do
      [ -f "$rq" ] && echo fe > "$rq" 2>/dev/null || true
    done
  fi
}

# 创建并保持固定 NVRAM MAC 的 Wi-Fi Direct 专用接口 p2p0（澎湃智联/跨屏协同绑定固定接口名与对端信任 MAC）
ensure_p2p0() {
  [ -d /sys/class/net/wlan0 ] || return 0
  nv_p2p=$(sed -n 's/^wlan0=\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\).*/\1:\2:\3:\4:\5:\6/p' /mnt/vendor/persist/wlan/wlan_mac.bin 2>/dev/null | tr 'A-F' 'a-f' | head -n 1)
  wmac="$nv_p2p"
  [ -z "$wmac" ] && wmac=$(cat /sys/class/net/wlan0/address 2>/dev/null)
  case "$wmac" in
    00:00:00:00:00:00|"") return 0 ;;
  esac
  b0=$(( (0x${wmac%%:*} ^ 0x02) | 0x02 ))
  [ "$b0" -eq "$((0x${wmac%%:*}))" ] && b0=$(( b0 ^ 0x04 ))
  pmac=$(printf "%02x:%s" "$b0" "${wmac#*:}")
  if [ -d /sys/class/net/p2p0 ]; then
    pmac_cur=$(cat /sys/class/net/p2p0/address 2>/dev/null)
    if [ "$pmac_cur" = "$pmac" ]; then
      return 0
    fi
    run_iw dev p2p0 del || true
  fi
  phy_name=$(basename "$(readlink /sys/class/net/wlan0/phy80211 2>/dev/null)" 2>/dev/null)
  [ -z "$phy_name" ] && phy_name=phy0
  if run_iw phy "$phy_name" interface add p2p0 type managed addr "$pmac"; then
    tune_wifi_netdev p2p0
    /debug_ramdisk/resetprop wifi.direct.interface p2p0 2>/dev/null || true
    logk "p2p0 ready on $phy_name (mac=$pmac)"
  fi
}

# 异步重绑内建 ath11k_pci (0000:01:00.0) 加载 QCA6390 Wi-Fi 固件、原厂 MAC 与 CN 频段，不阻塞早期 USB ADB
(
  echo "reno bbr cubic" > /proc/sys/net/ipv4/tcp_allowed_congestion_control 2>/dev/null || true
  echo cubic > /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || true
  if [ ! -d /sys/class/net/wlan0 ] && [ -d /sys/bus/pci/devices/0000:01:00.0 ]; then
    [ -e /sys/bus/pci/drivers/ath11k_pci/0000:01:00.0 ] && \
      echo 0000:01:00.0 > /sys/bus/pci/drivers/ath11k_pci/unbind 2>/dev/null || true
    echo 0000:01:00.0 > /sys/bus/pci/drivers/ath11k_pci/bind 2>/dev/kmsg || true
  fi
  w=0
  while [ $w -lt 80 ] && [ ! -d /sys/class/net/wlan0 ]; do
    sleep 0.1
    w=$((w + 1))
  done
  if [ -d /sys/class/net/wlan0 ]; then
    pwait_w=0
    while [ $pwait_w -lt 40 ] && [ ! -f /mnt/vendor/persist/wlan/wlan_mac.bin ]; do
      sleep 0.1
      pwait_w=$((pwait_w + 1))
    done
    nv_mac=$(sed -n 's/^wlan0=\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\)\([0-9A-Fa-f]\{2\}\).*/\1:\2:\3:\4:\5:\6/p' /mnt/vendor/persist/wlan/wlan_mac.bin 2>/dev/null | tr 'A-F' 'a-f' | head -n 1)
    [ -z "$nv_mac" ] && nv_mac="02:00:63:90:00:01"
    cur_mac=$(cat /sys/class/net/wlan0/address 2>/dev/null)
    if [ "$cur_mac" != "$nv_mac" ]; then
      /system/bin/ip link set dev wlan0 down 2>/dev/null || true
      /system/bin/ip link set dev wlan0 address "$nv_mac" 2>/dev/null || true
    fi
    run_iw reg set CN || true
    tune_wifi_netdev wlan0
    ensure_p2p0
    touch /dev/wlan 2>/dev/null || true
    chmod 0666 /dev/wlan 2>/dev/null || true
    /debug_ramdisk/resetprop wifi.interface wlan0 2>/dev/null || true
    /debug_ramdisk/resetprop wifi.direct.interface p2p0 2>/dev/null || true
    /debug_ramdisk/resetprop wlan.driver.status ok 2>/dev/null || true
    logk "wlan0 ready (mac=$(cat /sys/class/net/wlan0/address 2>/dev/null), tx=off, rps=fe, cc=cubic)"
  fi
) &

# 挂载 SLPI HexagonFS 内存目录并拉起 elish618_hexagonrpcd，唤醒 SLPI 传感器协处理器 (LSM6DSO 加速度计/陀螺仪 + TCS3701 光感)
(
  setprop ctl.stop vendor.sensors-hal-1-0 2>/dev/null || true
  pwait=0
  while [ $pwait -lt 60 ] && [ ! -d /mnt/vendor/persist/sensors/registry ]; do
    sleep 0.1
    pwait=$((pwait + 1))
  done
  rm -rf /dev/elish618_hfs
  mkdir -p /dev/elish618_hfs
  mount -t tmpfs -o mode=0755 tmpfs /dev/elish618_hfs 2>/dev/null || true
  mkdir -p /dev/elish618_hfs/sensors/registry /dev/elish618_hfs/socinfo
  ln -sf /vendor/etc/acdbdata /dev/elish618_hfs/acdb
  ln -sf /vendor/dsp /dev/elish618_hfs/dsp
  ln -sf /vendor/etc/sensors/config /dev/elish618_hfs/sensors/config
  ln -sf /vendor/etc/sensors/sns_reg_config /dev/elish618_hfs/sensors/sns_reg.conf
  cp -r /mnt/vendor/persist/sensors/* /dev/elish618_hfs/sensors/registry/ 2>/dev/null || true
  chmod -R 0777 /dev/elish618_hfs/sensors/registry 2>/dev/null || true

  echo "ELISH" > /dev/elish618_hfs/socinfo/hw_platform
  echo "0" > /dev/elish618_hfs/socinfo/platform_subtype
  echo "0" > /dev/elish618_hfs/socinfo/platform_subtype_id
  echo "131072" > /dev/elish618_hfs/socinfo/platform_version
  cat /sys/devices/soc0/soc_id > /dev/elish618_hfs/socinfo/soc_id 2>/dev/null || echo "356" > /dev/elish618_hfs/socinfo/soc_id
  cat /sys/devices/soc0/revision > /dev/elish618_hfs/socinfo/revision 2>/dev/null || echo "2.1" > /dev/elish618_hfs/socinfo/revision

  # 用精简必选传感器列表覆盖 sensors_list.txt（不写磁盘），使 vendor.sensors-hal-1-0 在 0.2s 内完成全部 45 个传感器注册
  printf "accel\ngyro\n" > /dev/elish618_ov/min_sensors_list.txt
  chmod 0644 /dev/elish618_ov/min_sensors_list.txt
  if [ -f /mnt/vendor/persist/sensors/sensors_list.txt ]; then
    umount /mnt/vendor/persist/sensors/sensors_list.txt 2>/dev/null || true
    mount -o bind /dev/elish618_ov/min_sensors_list.txt /mnt/vendor/persist/sensors/sensors_list.txt 2>/dev/null || true
  fi

  # 启动 SDSP SENSORS_PD (-s) 常驻监听、ADSP ROOT_PD 常驻监听与 SDSP 启动窗口期 10 秒 ROOT_PD 监听
  (
    while true; do
      if [ -e /dev/fastrpc-sdsp ]; then
        chmod 0666 /dev/fastrpc-* 2>/dev/null || true
        /debug_ramdisk/elish618_hexagonrpcd -f /dev/fastrpc-sdsp -d sdsp -s -R /dev/elish618_hfs >/dev/null 2>&1
      fi
      sleep 0.05
    done
  ) &
  (
    while true; do
      if [ -e /dev/fastrpc-adsp ]; then
        chmod 0666 /dev/fastrpc-* 2>/dev/null || true
        /debug_ramdisk/elish618_hexagonrpcd -f /dev/fastrpc-adsp -d adsp -R /dev/elish618_hfs >/dev/null 2>&1
      fi
      sleep 0.2
    done
  ) &
  (
    r_iter=0
    while [ $r_iter -lt 250 ]; do
      if [ -e /dev/fastrpc-sdsp ]; then
        /debug_ramdisk/elish618_hexagonrpcd -f /dev/fastrpc-sdsp -d sdsp -R /dev/elish618_hfs >/dev/null 2>&1
      fi
      sleep 0.04
      r_iter=$((r_iter + 1))
    done
  ) &

  for rp in /sys/class/remoteproc/remoteproc*; do
    rp_name=$(cat "$rp/name" 2>/dev/null)
    rp_state=$(cat "$rp/state" 2>/dev/null)
    if [ "$rp_name" = "slpi" ]; then
      if [ "$rp_state" = "running" ]; then
        echo stop > "$rp/state" 2>/dev/null || true
        sleep 0.25
      fi
      echo start > "$rp/state" 2>/dev/null && logk "started slpi with elish618_hexagonrpcd attached" || true
    elif [ "$rp_state" = "offline" ]; then
      echo start > "$rp/state" 2>/dev/null && logk "started $(basename "$rp") ($rp_name)" || true
    fi
  done

  sleep 2.2
  chmod 0666 /dev/fastrpc-* /dev/snd/* /sys/class/leds/*/brightness /sys/class/leds/*/max_brightness 2>/dev/null || true
  setprop ctl.restart vendor.sensors-hal-1-0 2>/dev/null || setprop ctl.start vendor.sensors-hal-1-0 2>/dev/null || true
  logk "restarted vendor.sensors-hal-1-0 with SLPI registry ready"
  # 等待 ADSP APR 声卡异步注册完成后赋予 /dev/snd/* 读写权限，供 32 位 vendor.audio-hal 使用
  swait=0
  while [ $swait -lt 60 ] && [ ! -e /dev/snd/controlC0 ]; do
    sleep 0.2
    swait=$((swait + 1))
  done
  chmod 0666 /dev/snd/* /sys/class/leds/*/brightness /sys/class/leds/*/max_brightness 2>/dev/null || true
) &

# 优化主线 Adreno 650 GPU、UFS 与 Kryo 585 CPU schedutil 响应（亮屏保底消除侧滑返回延迟，息屏自动放宽省电）
apply_perf_floors() {
  if [ "$1" = "idle" ]; then
    echo 300000 > /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq 2>/dev/null || true
    echo 710400 > /sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq 2>/dev/null || true
    echo 844800 > /sys/devices/system/cpu/cpufreq/policy7/scaling_min_freq 2>/dev/null || true
    for gdf in /sys/class/devfreq/*gpu*; do
      [ -d "$gdf" ] && echo 305000000 > "$gdf/min_freq" 2>/dev/null || true
    done
    for udf in /sys/class/devfreq/*ufshc*; do
      [ -d "$udf" ] && echo 37500000 > "$udf/min_freq" 2>/dev/null || true
    done
  else
    echo 1248000 > /sys/devices/system/cpu/cpufreq/policy0/scaling_min_freq 2>/dev/null || true
    echo 1958400 > /sys/devices/system/cpu/cpufreq/policy4/scaling_min_freq 2>/dev/null || true
    echo 2265600 > /sys/devices/system/cpu/cpufreq/policy7/scaling_min_freq 2>/dev/null || true
    for sg in /sys/devices/system/cpu/cpufreq/policy*/schedutil; do
      if [ -d "$sg" ]; then
        echo 0 > "$sg/rate_limit_us" 2>/dev/null || echo 0 > "$sg/up_rate_limit_us" 2>/dev/null || true
      fi
    done
    for gdf in /sys/class/devfreq/*gpu*; do
      if [ -d "$gdf" ]; then
        echo 10 > "$gdf/polling_interval" 2>/dev/null || true
        echo 670000000 > "$gdf/min_freq" 2>/dev/null || echo 587000000 > "$gdf/min_freq" 2>/dev/null || true
      fi
    done
    for udf in /sys/class/devfreq/*ufshc*; do
      [ -d "$udf" ] && echo 300000000 > "$udf/min_freq" 2>/dev/null || true
    done
  fi
}
apply_perf_floors active

# 加载 NT36523 SPI 电容触控模块（严格等待 elish618_composer3 完成 1->0->1 双通道 DSI 复位亮屏后再加载，防止冲掉 TDDI SRAM 固件）
if [ -f /debug_ramdisk/nt36523_ts.ko ]; then
  dwait=0
  while [ $dwait -lt 50 ] && [ ! -f /dev/elish618_drm_ready ]; do
    sleep 0.1
    dwait=$((dwait + 1))
  done
  sleep 0.3
  insmod /debug_ramdisk/nt36523_ts.ko 2>/dev/kmsg && logk "loaded nt36523_ts.ko touchscreen module" || logk "insmod nt36523_ts.ko failed"
fi

# 2. 等待 /data 挂载完成（通常在 late-fs ~10s）
i=0
while [ $i -lt 8 ]; do
  [ -d /data/system ] && break
  sleep 1
  i=$((i + 1))
done

/debug_ramdisk/resetprop ro.adb.secure 0 2>/dev/null || true
/debug_ramdisk/resetprop ro.debuggable 1 2>/dev/null || true
/debug_ramdisk/resetprop service.adb.root 1 2>/dev/null || true
/debug_ramdisk/resetprop persist.sys.usb.config adb 2>/dev/null || true
/debug_ramdisk/resetprop sys.usb.config adb 2>/dev/null || true
/debug_ramdisk/resetprop sys.usb.state adb 2>/dev/null || true
/debug_ramdisk/resetprop sys.usb.configfs 1 2>/dev/null || true
/debug_ramdisk/resetprop sys.usb.controller a600000.dwc3 2>/dev/null || true
setprop ctl.stop adbd 2>/dev/null || true

mkdir -p /config /dev/usb-ffs /dev/usb-ffs/adb /dev/usb-ffs/mtp
mount -t configfs none /config 2>/dev/null || true
G=/config/usb_gadget/g1

# 清理所有未就绪的非 ffs.adb 符号链接（仅当 MtpService 打开 /dev/usb-ffs/mtp/ep1 时放行 f2 -> ffs.mtp），确保 UDC 始终能成功绑定
clean_and_link_adb() {
  mkdir -p "$G/strings/0x409" "$G/configs/b.1/strings/0x409" "$G/functions/ffs.adb" "$G/functions/ffs.mtp" 2>/dev/null || true
  echo 0x18d1 > "$G/idVendor" 2>/dev/null || true
  echo 0x4ee7 > "$G/idProduct" 2>/dev/null || true
  echo 0x0200 > "$G/bcdUSB" 2>/dev/null || true
  dev_serial=$(sed -n 's/.*androidboot\.serialno=\([^ ]*\).*/\1/p' /proc/cmdline 2>/dev/null | head -n 1)
  [ -z "$dev_serial" ] && dev_serial=$(getprop ro.boot.serialno 2>/dev/null)
  [ -z "$dev_serial" ] && dev_serial="elish-618"
  echo "$dev_serial" > "$G/strings/0x409/serialnumber" 2>/dev/null || true
  echo "Xiaomi" > "$G/strings/0x409/manufacturer" 2>/dev/null || true
  echo "Pad5Pro-Linux-6.18.32" > "$G/strings/0x409/product" 2>/dev/null || true
  echo "adb" > "$G/configs/b.1/strings/0x409/configuration" 2>/dev/null || true
  echo 500 > "$G/configs/b.1/MaxPower" 2>/dev/null || true

  need_relink=0
  for entry in "$G/configs/b.1/"*; do
    if [ -L "$entry" ]; then
      bname=$(basename "$entry")
      if [ "$bname" = "f2" ] && [ -e /dev/usb-ffs/mtp/ep1 ]; then
        continue
      fi
      if [ "$bname" != "f1" ]; then
        rm -f "$entry" 2>/dev/null || true
        need_relink=1
      fi
    fi
  done
  if [ ! -L "$G/configs/b.1/f1" ] || [ "$need_relink" -eq 1 ]; then
    echo "" > "$G/UDC" 2>/dev/null || true
    for entry in "$G/configs/b.1/"*; do
      [ -L "$entry" ] && rm -f "$entry" 2>/dev/null || true
    done
    ln -s "$G/functions/ffs.adb" "$G/configs/b.1/f1" 2>/dev/kmsg || true
    if [ -e /dev/usb-ffs/mtp/ep1 ]; then
      ln -s "$G/functions/ffs.mtp" "$G/configs/b.1/f2" 2>/dev/kmsg || true
    fi
  fi
}

clean_and_link_adb
mount -t functionfs adb /dev/usb-ffs/adb -o uid=2000,gid=2000 2>/dev/null || true
mount -t functionfs mtp /dev/usb-ffs/mtp -o rmode=0770,fmode=0660,uid=1024,gid=1024,no_disconnect=1 2>/dev/null || true

# 直接通过 ELF DT_RUNPATH (/debug_ramdisk:/system/lib64) 启动 adbd_elish；
# 当 apexd 与 derive_classpath 就绪后通过 nsenter -t 1 -m 进入完整 41-APEX 运行时挂载命名空间，并注入 BOOTCLASSPATH 使 input/wm/pm/uiautomator 开箱可用
APEX_NS_SWITCHED=0
CLASSPATH_LOADED=0
SF_LOCKED=0
BOOT_TUNED=0
WLAN_WAS_UP=0
WIFI_PS_TICK=0
SCREEN_PERF_STATE="active"
load_runtime_classpath() {
  if [ -s /data/system/environ/classpath ]; then
    eval "$(sed -nE 's/^[[:space:]]*export[[:space:]]+([^[:space:]]+)[[:space:]]+(.*)$/export \1="\2"/p' /data/system/environ/classpath)" 2>/dev/null || true
  fi
  if [ -z "$BOOTCLASSPATH" ]; then
    zpid=$(pidof zygote64 2>/dev/null | awk '{print $1}')
    if [ -n "$zpid" ] && [ -r "/proc/$zpid/environ" ]; then
      eval "$(tr '\0' '\n' < "/proc/$zpid/environ" | grep -E '^(BOOTCLASSPATH|DEX2OATBOOTCLASSPATH|SYSTEMSERVERCLASSPATH|STANDALONE_SYSTEMSERVER_JARS)=' | sed 's/^/export /')" 2>/dev/null || true
    fi
  fi
  [ -n "$BOOTCLASSPATH" ] && CLASSPATH_LOADED=1
}
launch_adbd() {
  unset LD_LIBRARY_PATH
  if [ "$(getprop apexd.status 2>/dev/null)" = "ready" ] && [ -x /system/bin/nsenter ]; then
    load_runtime_classpath
    /system/bin/nsenter -t 1 -m -- /debug_ramdisk/adbd_elish --root_seclabel=u:r:magisk:s0 >/dev/kmsg 2>&1 &
    ADBD_PID=$!
    APEX_NS_SWITCHED=1
  else
    /debug_ramdisk/adbd_elish --root_seclabel=u:r:magisk:s0 >/dev/kmsg 2>&1 &
    ADBD_PID=$!
  fi
  sleep 0.2
  if ! kill -0 "$ADBD_PID" 2>/dev/null; then
    logk "DT_RUNPATH launch exited, falling back to LD_LIBRARY_PATH"
    LD_LIBRARY_PATH=/debug_ramdisk:/system/lib64 /debug_ramdisk/adbd_elish --root_seclabel=u:r:magisk:s0 >/dev/kmsg 2>&1 &
    ADBD_PID=$!
  fi
  logk "adbd_elish pid=$ADBD_PID apex_ns=$APEX_NS_SWITCHED cp=$CLASSPATH_LOADED"
}

launch_adbd

UDC=$(ls /sys/class/udc 2>/dev/null | head -n 1)
i=0
while [ $i -lt 50 ]; do
  if [ -e /dev/usb-ffs/adb/ep1 ] && [ -n "$UDC" ]; then
    echo "$UDC" > "$G/UDC" 2>/dev/null || true
    if [ "$(cat "$G/UDC" 2>/dev/null)" = "$UDC" ]; then
      logk "UDC=$UDC BOUND SUCCESSFULLY at iter=$i!"
      break
    fi
  fi
  sleep 0.1
  i=$((i + 1))
done

# 1 秒级持久 ADB + UDC 守护循环：拦截 UsbDeviceManager / UsbGadget 切模式导致的断连，并在 APEX 就绪后平滑切入默认挂载命名空间
while true; do
  sleep 1
  if [ "$(getprop init.svc.adbd 2>/dev/null)" = "running" ]; then
    setprop ctl.stop adbd 2>/dev/null || true
  fi
  if [ "$APEX_NS_SWITCHED" -eq 0 ] && [ "$(getprop apexd.status 2>/dev/null)" = "ready" ]; then
    logk "apexd.status=ready detected, switching adbd_elish into pid 1 runtime mount namespace"
    kill "$ADBD_PID" 2>/dev/null || true
    wait "$ADBD_PID" 2>/dev/null || true
  elif [ "$CLASSPATH_LOADED" -eq 0 ] && [ -s /data/system/environ/classpath ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    logk "runtime BOOTCLASSPATH ready, refreshing adbd_elish environment"
    kill "$ADBD_PID" 2>/dev/null || true
    wait "$ADBD_PID" 2>/dev/null || true
  fi
  if ! kill -0 "$ADBD_PID" 2>/dev/null; then
    /debug_ramdisk/resetprop ro.adb.secure 0 2>/dev/null || true
    launch_adbd
    sleep 0.3
  fi
  if [ "$SF_LOCKED" -eq 0 ] && [ "$(getprop init.svc.surfaceflinger 2>/dev/null)" = "running" ]; then
    /system/bin/service call SurfaceFlinger 1035 i32 0 >/dev/null 2>&1 && SF_LOCKED=1 || true
  fi
  if [ "$BOOT_TUNED" -eq 0 ] && [ "$(getprop sys.boot_completed 2>/dev/null)" = "1" ]; then
    BOOT_TUNED=1
    /system/bin/nsenter -t 1 -m -- /system/bin/service call SurfaceFlinger 1035 i32 0 >/dev/null 2>&1 || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put system peak_refresh_rate 120.0 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put system min_refresh_rate 120.0 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put system user_refresh_rate 120 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put system speed_mode 1 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd device_config put surface_flinger_native_boot toolkit_set_frame_rate_read_only false 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put system accelerometer_rotation 1 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put secure lock_screen_lock_after_timeout 0 2>/dev/null || true
    # 首次初始化设为澎湃极速桌面动画 (2 = 极速)、开启柔光玻璃材质与返回手势动画，后续保留用户自定义设置
    if [ ! -f /data/system/.elish618_anim_init_v5 ]; then
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put system miui_home_animation_rate 2 2>/dev/null || true
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put system background_blur_enable 1 2>/dev/null || true
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put secure background_blur_enable 1 2>/dev/null || true
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put secure material_style 1 2>/dev/null || true
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global enable_back_animation 1 2>/dev/null || true
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global window_animation_scale 1.0 2>/dev/null || true
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global transition_animation_scale 1.0 2>/dev/null || true
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global animator_duration_scale 1.0 2>/dev/null || true
      touch /data/system/.elish618_anim_init_v5 2>/dev/null || true
    fi
    if [ ! -f /data/system/.elish618_weather_gl_v1 ]; then
      rm -rf /data/user_de/0/com.miui.weather2/mgl_shader_cache/* /data/user/0/com.miui.weather2/cache/* 2>/dev/null || true
      touch /data/system/.elish618_weather_gl_v1 2>/dev/null || true
    fi
    # 覆盖原厂 init.rc on property:sys.boot_completed=1 写回的 watermark_scale_factor=1 与低频保底
    echo 0 > /proc/sys/vm/watermark_boost_factor 2>/dev/null || true
    echo 65536 > /proc/sys/vm/min_free_kbytes 2>/dev/null || true
    echo 300 > /proc/sys/vm/watermark_scale_factor 2>/dev/null || true
    apply_perf_floors active
    SCREEN_PERF_STATE="active"
    chmod 0666 /dev/media* /dev/video* /dev/v4l-subdev* /dev/snd/* /sys/class/leds/*/brightness /sys/class/leds/*/max_brightness 2>/dev/null || true
    (
      sleep 5
      echo 0 > /proc/sys/vm/watermark_boost_factor 2>/dev/null || true
      echo 65536 > /proc/sys/vm/min_free_kbytes 2>/dev/null || true
      echo 300 > /proc/sys/vm/watermark_scale_factor 2>/dev/null || true
      apply_perf_floors active
      chmod 0666 /dev/media* /dev/video* /dev/v4l-subdev* /dev/snd/* /sys/class/leds/*/brightness /sys/class/leds/*/max_brightness 2>/dev/null || true
    ) &
    if [ "$(/system/bin/nsenter -t 1 -m -- /system/bin/cmd settings get global stay_on_while_plugged_in 2>/dev/null)" = "15" ]; then
      /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global stay_on_while_plugged_in 0 2>/dev/null || true
    fi
    /system/bin/nsenter -t 1 -m -- /system/bin/pm disable-user --user 0 com.goodix.gftest >/dev/null 2>&1 || true
    /system/bin/nsenter -t 1 -m -- /system/bin/pm disable-user --user 0 com.xiaomi.aicr >/dev/null 2>&1 || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global wifi_power_save 0 2>/dev/null || true
    # 关闭澎湃云控网络优先级/后台流量丢包限速开关与已连接状态跨信道定位扫频（保留 ble_scan_always_enabled=1 供澎湃妙享发现）
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global cloud_network_priority_enabled off 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global cloud_mtk_wifi_traffic_priority_mode off 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global wifi_scan_always_enabled 0 2>/dev/null || true
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd settings put global ble_scan_always_enabled 1 2>/dev/null || true
    echo on > /sys/bus/pci/devices/0000:00:00.0/power/control 2>/dev/null || true
    echo on > /sys/bus/pci/devices/0000:01:00.0/power/control 2>/dev/null || true
    for aspm_f in /sys/bus/pci/devices/0000:01:00.0/link/*aspm*; do
      [ -f "$aspm_f" ] && echo 0 > "$aspm_f" 2>/dev/null || true
    done
    /system/bin/nsenter -t 1 -m -- /system/bin/cmd wifi force-country-code enabled CN 2>/dev/null || true
    echo "reno bbr cubic" > /proc/sys/net/ipv4/tcp_allowed_congestion_control 2>/dev/null || true
    echo cubic > /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || true
    tune_wifi_netdev wlan0
    tune_wifi_netdev p2p0
    # 若核心高频系统包因覆盖挂载、清空数据或更新回退至 verify (Nterp 解释执行)，后台异步补齐 AOT speed 编译消除下拉/回桌面解释器抖动
    (
      sleep 8
      if ! /system/bin/nsenter -t 1 -m -- /system/bin/dumpsys package com.android.systemui 2>/dev/null | grep -q "status=speed"; then
        for pkg in com.android.systemui com.miui.home com.android.settings com.xiaomi.account com.miui.cloudservice com.miui.securitycenter com.miui.personalassistant com.xiaomi.mi_connect_service com.xiaomi.mirror com.xiaomi.market; do
          /system/bin/nsenter -t 1 -m -- /system/bin/cmd package compile -m speed -f "$pkg" >/dev/null 2>&1 || true
        done
        logk "completed background speed AOT dexopt for SystemUI/Launcher/Settings/Cloud/HyperConnect"
      fi
    ) &
    logk "locked SurfaceFlinger activeConfig=0 (120Hz), initialized fast animation/blur, disabled aicr, and tuned Wi-Fi (tx=off, rps=fe, cc=cubic, ps=off)"
  fi
  # 常驻守护 kswapd 空闲页水位 (防 Mimd/SmartPower 改回 1 触发 1.4s Gralloc 同步回收卡顿) 并随屏幕开关切换 CPU/GPU/UFS 保底频率
  if [ "$BOOT_TUNED" -eq 1 ]; then
    [ "$(cat /proc/sys/vm/watermark_scale_factor 2>/dev/null)" != "300" ] && echo 300 > /proc/sys/vm/watermark_scale_factor 2>/dev/null || true
    [ "$(cat /proc/sys/vm/min_free_kbytes 2>/dev/null)" != "65536" ] && echo 65536 > /proc/sys/vm/min_free_kbytes 2>/dev/null || true
    [ "$(cat /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null)" != "cubic" ] && echo cubic > /proc/sys/net/ipv4/tcp_congestion_control 2>/dev/null || true
    blp=$(cat /sys/class/backlight/ktz8866-backlight/bl_power 2>/dev/null)
    if [ "$blp" = "0" ] && [ "$SCREEN_PERF_STATE" != "active" ]; then
      apply_perf_floors active
      run_iw dev wlan0 set power_save off || true
      SCREEN_PERF_STATE="active"
    elif [ -n "$blp" ] && [ "$blp" != "0" ] && [ "$SCREEN_PERF_STATE" != "idle" ]; then
      apply_perf_floors idle
      SCREEN_PERF_STATE="idle"
    fi
  fi
  # 当 WifiManager 将 wlan0 从 DOWN 拉起到 UP 或动态创建 p2p-p2p0-* 时，自动关闭损坏的 TX 硬件校验和卸载、开启多核 RPS 并抑制亮屏省电
  if [ -f /sys/class/net/wlan0/flags ]; then
    ensure_p2p0
    for rq0 in /sys/class/net/wlan*/queues/rx-0/rps_cpus /sys/class/net/p2p*/queues/rx-0/rps_cpus; do
      if [ -f "$rq0" ] && [ "$(cat "$rq0" 2>/dev/null)" != "fe" ]; then
        ifn=${rq0#/sys/class/net/}
        ifn=${ifn%%/queues/*}
        tune_wifi_netdev "$ifn"
      fi
    done
    wflags=$(cat /sys/class/net/wlan0/flags 2>/dev/null)
    case "$wflags" in
      *[13579bBdDfF])
        if [ "$WLAN_WAS_UP" -eq 0 ]; then
          WLAN_WAS_UP=1
          WIFI_PS_TICK=0
          tune_wifi_netdev wlan0
          /vendor/bin/hw/wpa_cli -p /data/vendor/wifi/wpa/sockets -i wlan0 set country CN >/dev/null 2>&1 || /system/bin/wpa_cli -p /data/vendor/wifi/wpa/sockets -i wlan0 set country CN >/dev/null 2>&1 || true
        elif [ "$SCREEN_PERF_STATE" = "active" ]; then
          WIFI_PS_TICK=$((WIFI_PS_TICK + 1))
          if [ "$WIFI_PS_TICK" -ge 15 ]; then
            WIFI_PS_TICK=0
            run_iw dev wlan0 set power_save off || true
          fi
        fi
        ;;
      *)
        WLAN_WAS_UP=0
        ;;
    esac
  fi
  # 检查是否存在未就绪的非 f1 链接或 UDC 被解绑
  rogue=0
  for entry in "$G/configs/b.1/"*; do
    if [ -L "$entry" ]; then
      bname=$(basename "$entry")
      if [ "$bname" = "f2" ] && [ -e /dev/usb-ffs/mtp/ep1 ]; then
        continue
      fi
      if [ "$bname" != "f1" ]; then
        rogue=1
      fi
    fi
  done
  cur=$(cat "$G/UDC" 2>/dev/null)
  if [ "$rogue" -eq 1 ] || [ -z "$cur" ] || [ "$cur" = "none" ]; then
    clean_and_link_adb
    if [ -n "$UDC" ] && [ -e /dev/usb-ffs/adb/ep1 ]; then
      echo "$UDC" > "$G/UDC" 2>/dev/null || true
      logk "re-bound UDC=$UDC (rogue=$rogue)"
    fi
  fi
done
"""

# early-fs 同步脚本：在 build.prop 加载之后、HAL/SurfaceFlinger 启动之前覆盖图形栈与 USB 属性并复位屏幕硬件
PROPS_SH_CONTENT = r"""#!/system/bin/sh
logk() { echo "elish618_props: $*" > /dev/kmsg 2>/dev/null; }

case "$(uname -r)" in
  6.*) ;;
  *) exit 0 ;;
esac

echo 0 > /sys/fs/selinux/enforce 2>/dev/null || setenforce 0 2>/dev/null || true

# 0. 阻断 flags_health_check 因 4.19 残余服务退出卸载非 bootstrap APEX 或触发回滚重启
if [ -f /system/bin/flags_health_check ] && [ -x /dev/elish618_ov/noop.sh ] && ! mount | grep -q " /system/bin/flags_health_check "; then
  mount -o bind /dev/elish618_ov/noop.sh /system/bin/flags_health_check 2>/dev/kmsg && \
    logk "bind-mounted noop.sh onto /system/bin/flags_health_check"
fi

# 在 on fs 完成 overlay 挂载之后、zygote/bootanim 启动之前：
# 1) 屏蔽纯 Wi-Fi 平板上因缺少蜂窝调制解调器而以 2Hz 崩溃重启抢占锁的 TeleService / HyperPhone；
# 2) 将全部澎湃横屏开机动画等比缩放为 1600x2400 内存副本并覆盖挂载。
if [ "$1" = "--post-fs" ]; then
  mkdir -p /dev/elish618_ov/empty_dir
  chmod 0755 /dev/elish618_ov/empty_dir
  for td in /system/priv-app/TeleService /system_ext/priv-app/HyperPhone /product/app/AICR /product/priv-app/AICR /system_ext/app/AICR /system_ext/priv-app/AICR; do
    if [ -d "$td" ] && ! mount | grep -q " $td "; then
      mount -o bind /dev/elish618_ov/empty_dir "$td" 2>/dev/kmsg && \
        logk "masked Wi-Fi-only crash-loop telephony dir $td" || true
    fi
  done
  if [ -x /debug_ramdisk/elish618_gpumem_bpf ]; then
    mkdir -p /dev/elish618_ov/ba
    chmod 0755 /dev/elish618_ov/ba
    idx_ba=0
    for zf in /product/media/bootanimation*.zip; do
      if [ -f "$zf" ]; then
        idx_ba=$((idx_ba + 1))
        out_zf="/dev/elish618_ov/ba/ba_${idx_ba}.zip"
        if /debug_ramdisk/elish618_gpumem_bpf --patch-bootanim "$zf" "$out_zf" 2>/dev/null; then
          mount -o bind "$out_zf" "$zf" 2>/dev/kmsg || true
        fi
      fi
    done
    logk "patched and bind-mounted 1600x2400 bootanimation zips on post-fs (count=$idx_ba)"
    if [ -f /system_ext/framework/miui-wifi-service.jar ] && \
       /debug_ramdisk/elish618_gpumem_bpf --patch-wifi-jar /system_ext/framework/miui-wifi-service.jar /dev/elish618_ov/miui-wifi-service.jar 2>/dev/kmsg; then
      chmod 0644 /dev/elish618_ov/miui-wifi-service.jar
      chcon u:object_r:system_file:s0 /dev/elish618_ov/miui-wifi-service.jar 2>/dev/null || true
      mount -o bind /dev/elish618_ov/miui-wifi-service.jar /system_ext/framework/miui-wifi-service.jar 2>/dev/kmsg || true
      if [ -d /system_ext/framework/oat/arm64 ]; then
        mkdir -p /dev/elish618_ov/wifi_oat_u /dev/elish618_ov/wifi_oat_w
        chmod 0755 /dev/elish618_ov/wifi_oat_u /dev/elish618_ov/wifi_oat_w
        if mount -t overlay overlay -o lowerdir=/system_ext/framework/oat/arm64,upperdir=/dev/elish618_ov/wifi_oat_u,workdir=/dev/elish618_ov/wifi_oat_w /system_ext/framework/oat/arm64 2>/dev/kmsg; then
          chmod 0755 /system_ext/framework/oat/arm64
          rm -f /system_ext/framework/oat/arm64/miui-wifi-service* 2>/dev/null || true
        fi
      fi
      logk "patched and bind-mounted miui-wifi-service.jar (P2P GO null-mac fix)"
    fi
  fi
fi

# 一次性按授权在 early-fs（/data 挂载前）格式化无加密 f2fs 数据分区，随后自动删除标记避免重复执行
if [ "$1" != "--post-fs" ] && [ -f /metadata/.elish618_wipe_userdata_once ]; then
  rm -f /metadata/.elish618_wipe_userdata_once
  rm -rf /metadata/password_slots/* /metadata/apex/* /metadata/staged-install/* /metadata/watchdog/* 2>/dev/null || true
  sync
  UDEV=$(readlink -f /dev/block/by-name/userdata 2>/dev/null)
  [ -z "$UDEV" ] && UDEV="/dev/block/sda34"
  logk "formatting $UDEV with clean unencrypted f2fs (features=0x499)..."
  /system/bin/make_f2fs -f -t 0 -g android -O encrypt -O quota -O verity -w 4096 "$UDEV" >/dev/kmsg 2>&1
  sync
  logk "userdata format complete"
fi

# 保持启动阶段恒定舒适背光 (1350)，且仅在 composer3 完成早期亮屏后再写入，避免复位前闪屏
if [ "$(getprop sys.boot_completed 2>/dev/null)" != "1" ] && [ -f /dev/elish618_drm_ready ]; then
  for bl in /sys/class/backlight/*; do
    [ -f "$bl/bl_power" ] && echo 0 > "$bl/bl_power" 2>/dev/null || true
    [ -f "$bl/brightness" ] && echo 1350 > "$bl/brightness" 2>/dev/null || true
  done
fi

if [ -x /debug_ramdisk/resetprop ]; then
  /debug_ramdisk/resetprop debug.stagefright.c2inputsurface -1 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hardware.egl angle 2>/dev/null || true
  /debug_ramdisk/resetprop persist.graphics.egl angle 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hardware.vulkan adreno 2>/dev/null || true
  /debug_ramdisk/resetprop debug.angle.feature_overrides_disabled supportsSwapchainMaintenance1 2>/dev/null || true
  /debug_ramdisk/resetprop debug.angle.feature_overrides_enabled forceInitShaderVariables 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.nobootanimation 0 2>/dev/null || true
  /debug_ramdisk/resetprop debug.renderengine.backend skiavkthreaded 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hwui.use_vulkan true 2>/dev/null || true
  /debug_ramdisk/resetprop vendor.gralloc.disable_ubwc 1 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.has_HDR_display false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.protected_contents false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.use_color_management false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.use_content_detection_for_refresh_rate false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.enable_frame_rate_override false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.set_touch_timer_ms 0 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.set_idle_timer_ms 0 2>/dev/null || true
  /debug_ramdisk/resetprop vendor.display.enable_optimize_refresh 0 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.smartpower.limit.normal.max.refresh.rate.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.enable_advanced_sf_phase_offset 0 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.enable_gl_backpressure 0 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.disable_backpressure 1 2>/dev/null || true
  /debug_ramdisk/resetprop --delete debug.sf.high_fps_early_gl_phase_offset_ns 2>/dev/null || true
  /debug_ramdisk/resetprop --delete debug.sf.high_fps_early_phase_offset_ns 2>/dev/null || true
  /debug_ramdisk/resetprop --delete debug.sf.high_fps_late_app_phase_offset_ns 2>/dev/null || true
  /debug_ramdisk/resetprop --delete debug.sf.high_fps_late_sf_phase_offset_ns 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.use_phase_offsets_as_durations 1 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.late.sf.duration 10500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.early.sf.duration 10500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.earlyGl.sf.duration 10500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.late.app.duration 13500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.early.app.duration 13500000 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.earlyGl.app.duration 13500000 2>/dev/null || true
  /debug_ramdisk/resetprop ro.vendor.display.default_fps 120 2>/dev/null || true
  /debug_ramdisk/resetprop ro.vendor.dfps.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.vendor.smart_dfps.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.vendor.dfps.level 120 2>/dev/null || true
  /debug_ramdisk/resetprop ro.surface_flinger.supports_background_blur 1 2>/dev/null || true
  /debug_ramdisk/resetprop debug.renderengine.blur_algorithm kawase 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_blur_supported true 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_blur_status_default true 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_blur_setting 1 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_SFAnimation_refreshRate 66 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.sf.hwblur.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.background_qcom_blur false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.bionic_material_supported true 2>/dev/null || true
  /debug_ramdisk/resetprop --delete persist.sys.sf.dynamic.log 2>/dev/null || true
  /debug_ramdisk/resetprop --delete persist.debug.dfx_blur_log 2>/dev/null || true
  # 锁定控制中心快速单通 120Hz 实时背景模糊并关闭低端动画 (LowEndItemHolderAnimator) 与 RenderNode 裁剪，使磁贴视图与图标常驻预热
  /debug_ramdisk/resetprop debug.sysui.screenshot_blur 1 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computility.cpulevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computility.gpulevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computilityV2.cpulevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computilityV2.gpulevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.computilityV2.devicelevel 5 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.trim_rendernode.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.trim_rendernode_check.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hwui.texture_cache_flushrate 0.0 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hwui.texture_cache_size 144 2>/dev/null || true
  /debug_ramdisk/resetprop ro.hwui.layer_cache_size 96 2>/dev/null || true
  /debug_ramdisk/resetprop persist.miui.home_sf_anim true 2>/dev/null || true
  /debug_ramdisk/resetprop ro.launcher.blur.appLaunch 1 2>/dev/null || true
  /debug_ramdisk/resetprop ro.vendor.qspm.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.miui_scout_enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.stability.scout.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.stability.litescout.enable false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.stability.scout.check_frozen false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.sysrqOnAnr_D_state false 2>/dev/null || true
  /debug_ramdisk/resetprop service.sf.prime_shader_cache 0 2>/dev/null || true
  /debug_ramdisk/resetprop debug.sf.prime_shader_cache 0 2>/dev/null || true
  if [ -f /debug_ramdisk/ashmem_linux.ko ] && [ ! -e /dev/ashmem ]; then
    insmod /debug_ramdisk/ashmem_linux.ko 2>/dev/kmsg && logk "loaded ashmem_linux.ko (/dev/ashmem)" || logk "insmod ashmem_linux.ko failed"
    chmod 0666 /dev/ashmem 2>/dev/null || true
  fi
  if [ -e /dev/ashmem ]; then
    /debug_ramdisk/resetprop sys.use_memfd false 2>/dev/null || true
    /debug_ramdisk/resetprop persist.sys.use_memfd false 2>/dev/null || true
  else
    /debug_ramdisk/resetprop sys.use_memfd 1 2>/dev/null || true
    /debug_ramdisk/resetprop persist.sys.use_memfd true 2>/dev/null || true
  fi
  /debug_ramdisk/resetprop persist.sys.enable_rescue false 2>/dev/null || true
  /debug_ramdisk/resetprop persist.device_config.configuration.disable_rescue_party true 2>/dev/null || true
  /debug_ramdisk/resetprop persist.sys.usb.config adb 2>/dev/null || true
  /debug_ramdisk/resetprop sys.usb.config adb 2>/dev/null || true
  /debug_ramdisk/resetprop sys.usb.state adb 2>/dev/null || true
  logk "early-fs resetprop done (egl=$(getprop ro.hardware.egl) re=$(getprop debug.renderengine.backend) usb=$(getprop persist.sys.usb.config))"
fi
"""

# post-fs-data 同步脚本：在 zygote/SystemServer 启动前准备 IMTService 持久存储、挂载锁屏渐变毛玻璃 MiuiSystemUI 补丁并隔离 RescueParty 写盘
POSTFSDATA_SH_CONTENT = r"""#!/system/bin/sh
logk() { echo "elish618_pfd: $*" > /dev/kmsg 2>/dev/null; }
case "$(uname -r)" in
  6.*) ;;
  *) exit 0 ;;
esac
mkdir -p /data/vendor/images /data/vendor/images/mtd_kv
chown 1000:1000 /data/vendor/images /data/vendor/images/mtd_kv 2>/dev/null || true
chmod 0770 /data/vendor/images /data/vendor/images/mtd_kv 2>/dev/null || true

if [ -x /debug_ramdisk/elish618_gpumem_bpf ] && [ -f /system_ext/priv-app/MiuiSystemUI/MiuiSystemUI.apk ]; then
  mkdir -p /data/adb/elish618_cache
  chmod 0755 /data/adb/elish618_cache 2>/dev/null || true
  rm -f /data/adb/elish618_cache/MiuiSystemUI.apk 2>/dev/null || true
  SYSUI_CACHE=/data/adb/elish618_cache/MiuiSystemUI_v2.apk
  if [ ! -s "$SYSUI_CACHE" ]; then
    /debug_ramdisk/elish618_gpumem_bpf --patch-sysui-apk /system_ext/priv-app/MiuiSystemUI/MiuiSystemUI.apk "$SYSUI_CACHE" 2>/dev/kmsg || rm -f "$SYSUI_CACHE"
  fi
  if [ -s "$SYSUI_CACHE" ]; then
    chmod 0644 "$SYSUI_CACHE"
    chcon u:object_r:system_file:s0 "$SYSUI_CACHE" 2>/dev/null || true
    if mount -o bind "$SYSUI_CACHE" /system_ext/priv-app/MiuiSystemUI/MiuiSystemUI.apk 2>/dev/kmsg; then
      if [ -d /system_ext/priv-app/MiuiSystemUI/oat/arm64 ]; then
        mkdir -p /dev/elish618_ov/sysui_oat_u /dev/elish618_ov/sysui_oat_w
        chmod 0755 /dev/elish618_ov/sysui_oat_u /dev/elish618_ov/sysui_oat_w
        if mount -t overlay overlay -o lowerdir=/system_ext/priv-app/MiuiSystemUI/oat/arm64,upperdir=/dev/elish618_ov/sysui_oat_u,workdir=/dev/elish618_ov/sysui_oat_w /system_ext/priv-app/MiuiSystemUI/oat/arm64 2>/dev/kmsg; then
          chmod 0755 /system_ext/priv-app/MiuiSystemUI/oat/arm64
          rm -f /system_ext/priv-app/MiuiSystemUI/oat/arm64/MiuiSystemUI* 2>/dev/null || true
        fi
      fi
      logk "bind-mounted patched MiuiSystemUI.apk (lockscreen wallpaper gradient blur + 120Hz shade)"
    fi
  fi
fi

mkdir -p /data/server_configurable_flags
if ! mount | grep -q " /data/server_configurable_flags "; then
  mount -t tmpfs -o mode=0775,uid=1000,gid=1000 tmpfs /data/server_configurable_flags 2>/dev/kmsg
fi
logk "mounted RAM tmpfs for server_configurable_flags"
"""

VINTF_MAPPER5_XML = """<manifest version="1.0" type="device">
    <hal format="native">
        <name>mapper</name>
        <version>5.0</version>
        <interface>
            <instance>elish618</instance>
        </interface>
    </hal>
</manifest>
"""

VINTF_ALLOCATOR_XML = """<manifest version="1.0" type="device">
    <hal format="aidl">
        <name>android.hardware.graphics.allocator</name>
        <version>2</version>
        <fqname>IAllocator/default</fqname>
    </hal>
</manifest>
"""

VINTF_COMPOSER3_XML = """<manifest version="1.0" type="device">
    <hal format="aidl">
        <name>android.hardware.graphics.composer3</name>
        <version>3</version>
        <fqname>IComposer/default</fqname>
    </hal>
</manifest>
"""

KEYMINT_VINTF_BLOCK = """    <hal format="aidl">
        <name>android.hardware.security.keymint</name>
        <version>5</version>
        <fqname>IKeyMintDevice/default</fqname>
        <fqname>IRemotelyProvisionedComponent/default</fqname>
    </hal>
    <hal format="aidl">
        <name>android.hardware.security.sharedsecret</name>
        <version>1</version>
        <fqname>ISharedSecret/default</fqname>
    </hal>
    <hal format="aidl">
        <name>android.hardware.security.secureclock</name>
        <version>1</version>
        <fqname>ISecureClock/default</fqname>
    </hal>
    <hal format="aidl">
        <name>vendor.xiaomi.hardware.misauth</name>
        <version>1</version>
        <fqname>IMiSharedAuth/default</fqname>
    </hal>
    <hal format="aidl">
        <name>vendor.xiaomi.hardware.miauthsecretd</name>
        <version>1</version>
        <fqname>ICpaceService/default</fqname>
    </hal>
    <hal format="aidl">
        <name>vendor.xiaomi.hardware.aidl.mtdservice</name>
        <version>1</version>
        <fqname>IMTService/default</fqname>
    </hal>"""


GATEKEEPER_VINTF_BLOCK = """    <hal format="aidl">
        <name>android.hardware.gatekeeper</name>
        <version>1</version>
        <fqname>IGatekeeper/default</fqname>
    </hal>"""


BLUETOOTH_VINTF_BLOCK = """    <hal format="aidl">
        <name>android.hardware.bluetooth</name>
        <version>1</version>
        <fqname>IBluetoothHci/default</fqname>
    </hal>"""


STRIPPED_419_VINTF_HALS = [
    "android.hardware.soundtrigger",
    "android.hardware.bluetooth",
    "android.hardware.bluetooth.audio",
    "android.hardware.biometrics.fingerprint",
    "android.hardware.media.omx",
    "com.qualcomm.qti.bluetooth_audio",
    "com.qualcomm.qti.dpm.api",
    "vendor.qti.data.factory",
    "vendor.qti.hardware.audiohalext",
    "vendor.qti.hardware.bluetooth_audio",
    "vendor.qti.hardware.bluetooth_sar",
    "vendor.qti.hardware.btconfigstore",
    "vendor.qti.hardware.camera.postproc",
    "vendor.qti.hardware.dsp",
    "vendor.qti.hardware.iop",
    "vendor.qti.hardware.perf",
    "vendor.qti.hardware.perf2",
    "vendor.qti.hardware.qccvndhal",
    "vendor.qti.hardware.qseecom",
    "vendor.qti.hardware.qteeconnector",
    "vendor.qti.hardware.sensorscalibrate",
    "vendor.qti.hardware.soter",
    "vendor.qti.hardware.tui_comm",
    "vendor.qti.hardware.vpp",
    "vendor.qti.hardware.wifi.wifilearner",
    "vendor.qti.hardware.wifidisplaysession",
    "vendor.qti.imsrtpservice",
    "vendor.qti.qspmhal",
    "vendor.qti.sla.service",
    "vendor.xiaomi.hardware.citsensorservice",
    "vendor.xiaomi.hardware.displayfeature",
    "vendor.xiaomi.hardware.fingerprintextension",
    "vendor.xiaomi.hardware.mtdservice",
    "vendor.xiaomi.hardware.touchfeature",
]


def patch_vendor_manifest(orig_xml_path: str) -> bytes:
    """将原厂 manifest.xml 中的 Keymaster/Gatekeeper 替换为纯软 AIDL，并裁剪主线无驱动的 4.19 阻塞型 HIDL 声明。"""
    with open(orig_xml_path, "r", encoding="utf-8") as f:
        xml = f.read()

    patched = xml
    for hal_name in STRIPPED_419_VINTF_HALS:
        hpat = re.compile(
            r"\s*<hal format=\"(?:hidl|aidl)\">\s*<name>" + re.escape(hal_name) + r"</name>.*?</hal>",
            re.DOTALL,
        )
        patched = hpat.sub("", patched)

    km_pat = re.compile(
        r"\s*<hal format=\"hidl\">\s*<name>android\.hardware\.keymaster</name>.*?</hal>",
        re.DOTALL,
    )
    if not km_pat.search(patched):
        raise ValueError("原厂 vendor manifest.xml 中未找到 android.hardware.keymaster 段")
    patched = km_pat.sub("\n" + KEYMINT_VINTF_BLOCK, patched, count=1)

    gk_pat = re.compile(
        r"\s*<hal format=\"hidl\">\s*<name>android\.hardware\.gatekeeper</name>.*?</hal>",
        re.DOTALL,
    )
    if gk_pat.search(patched):
        patched = gk_pat.sub("\n" + GATEKEEPER_VINTF_BLOCK + "\n" + BLUETOOTH_VINTF_BLOCK, patched, count=1)

    return patched.encode("utf-8")


def align_up(n: int, align: int) -> int:
    return (n + align - 1) & ~(align - 1)


def cpio_entry(name: str, mode: int, data: bytes = b"", ino: int = 1) -> bytes:
    """构造单条 SVR4 newc cpio 归档记录。"""
    name_b = name.encode("utf-8") + b"\x00"
    nlink = 2 if (mode & 0o170000) == 0o040000 else 1
    hdr = (
        f"070701{ino:08x}{mode:08x}0000000000000000{nlink:08x}"
        f"00000000{len(data):08x}00000000000000000000000000000000"
        f"{len(name_b):08x}00000000"
    ).encode("ascii")
    entry = hdr + name_b
    entry += b"\x00" * (align_up(len(entry), 4) - len(entry))
    entry += data
    entry += b"\x00" * (align_up(len(entry), 4) - len(entry))
    return entry


def build_overlay_cpio(
    adbd_dir: str,
    keymint_bin: str,
    vendor_manifest_xml: str,
    graphics_dir: str,
    touch_ko: str,
    ashmem_ko: str,
) -> bytes:
    """把 overlay.d 脚本、adbd、纯软 KeyMint、主线图形栈、触控模块与 VINTF 覆盖打包为独立 cpio 段。"""
    chunks = []
    ino = 900001
    for d in ("overlay.d", "overlay.d/sbin"):
        chunks.append(cpio_entry(d, 0o040755, b"", ino))
        ino += 1

    chunks.append(cpio_entry("overlay.d/init.elish618.rc", 0o100644, INIT_RC_CONTENT.encode("utf-8"), ino))
    ino += 1
    chunks.append(cpio_entry("overlay.d/sbin/elish618_early.sh", 0o100755, EARLY_SH_CONTENT.encode("utf-8"), ino))
    ino += 1
    chunks.append(cpio_entry("overlay.d/sbin/elish618_props.sh", 0o100755, PROPS_SH_CONTENT.encode("utf-8"), ino))
    ino += 1
    chunks.append(cpio_entry("overlay.d/sbin/elish618_postfsdata.sh", 0o100755, POSTFSDATA_SH_CONTENT.encode("utf-8"), ino))
    ino += 1
    chunks.append(cpio_entry("overlay.d/sbin/elish618_keymint.sh", 0o100755, KEYMINT_SH_CONTENT.encode("utf-8"), ino))
    ino += 1
    chunks.append(cpio_entry("overlay.d/sbin/elish618_cam.sh", 0o100755, CAM_SH_CONTENT.encode("utf-8"), ino))
    ino += 1
    chunks.append(cpio_entry("overlay.d/sbin/elish618_adb.sh", 0o100755, ADB_SH_CONTENT.encode("utf-8"), ino))
    ino += 1
    chunks.append(cpio_entry("overlay.d/sbin/elish618_watchdog.sh", 0o100755, WATCHDOG_SH_CONTENT.encode("utf-8"), ino))
    ino += 1

    if os.path.isfile(keymint_bin) and os.path.isfile(vendor_manifest_xml):
        with open(keymint_bin, "rb") as f:
            chunks.append(cpio_entry("overlay.d/sbin/elish618_keymint", 0o100755, f.read(), ino))
            ino += 1
        chunks.append(
            cpio_entry("overlay.d/sbin/vendor_manifest_618.xml", 0o100644, patch_vendor_manifest(vendor_manifest_xml), ino)
        )
        ino += 1

    if touch_ko and os.path.isfile(touch_ko):
        with open(touch_ko, "rb") as f:
            chunks.append(cpio_entry("overlay.d/sbin/nt36523_ts.ko", 0o100644, f.read(), ino))
            ino += 1
        for fw_rel in ("nt36523-csot.bin", "nt36523-boe.bin"):
            fw_p = os.path.join("firmware", "novatek", fw_rel)
            if os.path.isfile(fw_p):
                with open(fw_p, "rb") as f:
                    chunks.append(cpio_entry(f"overlay.d/sbin/{fw_rel}", 0o100644, f.read(), ino))
                    ino += 1

    if ashmem_ko and os.path.isfile(ashmem_ko):
        with open(ashmem_ko, "rb") as f:
            chunks.append(cpio_entry("overlay.d/sbin/ashmem_linux.ko", 0o100644, f.read(), ino))
            ino += 1

    for vko in ("v4l2-mem2mem.ko", "videobuf2-dma-contig.ko", "venus-core.ko", "venus-dec.ko", "venus-enc.ko"):
        vp = os.path.join("dist", vko)
        if os.path.isfile(vp):
            with open(vp, "rb") as f:
                chunks.append(cpio_entry(f"overlay.d/sbin/{vko}", 0o100644, f.read(), ino))
                ino += 1

    # 打包主线图形栈与音频栈：elish618 线性 Gralloc 版 Turnip Vulkan + AIMapper V5 (32/64) + AIDL IAllocator V2 + AIDL IComposer3 V3 + ALSA Audio HAL
    if graphics_dir and os.path.isdir(graphics_dir):
        gfx_items = [
            ("vulkan.adreno.so",         "overlay.d/sbin/vulkan.adreno.so", 0o100644),
            ("lib64/mapper.elish618.so", "overlay.d/sbin/mapper64.elish618.so", 0o100644),
            ("lib32/mapper.elish618.so", "overlay.d/sbin/mapper32.elish618.so", 0o100644),
            ("lib64/libGLESv2.so",        "overlay.d/sbin/libGLESv2.so", 0o100644),
            ("lib64/libGLESv3.so",        "overlay.d/sbin/libGLESv3.so", 0o100644),
            ("lib64/camera.qcom.so",      "overlay.d/sbin/camera.qcom.so", 0o100644),
            ("lib64/libcameraopt_jni.so", "overlay.d/sbin/libcameraopt_jni.so", 0o100644),
            ("lib64/audio.primary.kona.so", "overlay.d/sbin/audio64.primary.kona.so", 0o100644),
            ("lib32/audio.primary.kona.so", "overlay.d/sbin/audio32.primary.kona.so", 0o100644),
            ("elish618_allocator",       "overlay.d/sbin/elish618_allocator", 0o100755),
            ("elish618_composer3",       "overlay.d/sbin/elish618_composer3", 0o100755),
            ("elish618_gatekeeper",      "overlay.d/sbin/elish618_gatekeeper", 0o100755),
            ("elish618_gpumem_bpf",      "overlay.d/sbin/elish618_gpumem_bpf", 0o100755),
            ("elish618_bluetooth",       "overlay.d/sbin/elish618_bluetooth", 0o100755),
            ("elish618_hexagonrpcd",     "overlay.d/sbin/elish618_hexagonrpcd", 0o100755),
        ]
        splash_p = os.path.join("assets", "splash_hyperos.rle")
        if os.path.isfile(splash_p):
            with open(splash_p, "rb") as f:
                chunks.append(cpio_entry("overlay.d/sbin/splash_hyperos.rle", 0o100644, f.read(), ino))
                ino += 1
        for rel, dst, mode in gfx_items:
            src_p = os.path.join(graphics_dir, rel)
            if not os.path.isfile(src_p):
                print(f"  [跳过] 缺少主线图形组件: {src_p}")
                continue
            with open(src_p, "rb") as f:
                chunks.append(cpio_entry(dst, mode, f.read(), ino))
                ino += 1
        chunks.append(cpio_entry("overlay.d/sbin/vintf_mapper5_618.xml", 0o100644, VINTF_MAPPER5_XML.encode("utf-8"), ino))
        ino += 1
        chunks.append(cpio_entry("overlay.d/sbin/vintf_allocator_618.xml", 0o100644, VINTF_ALLOCATOR_XML.encode("utf-8"), ino))
        ino += 1
        chunks.append(cpio_entry("overlay.d/sbin/vintf_composer3_618.xml", 0o100644, VINTF_COMPOSER3_XML.encode("utf-8"), ino))
        ino += 1

    adbd_bin = os.path.join(adbd_dir, "bin", "adbd")
    lib_dir = os.path.join(adbd_dir, "lib64")
    if not os.path.isfile(adbd_bin):
        raise FileNotFoundError(f"缺少原生 Android 17 adbd: {adbd_bin}")
    with open(adbd_bin, "rb") as f:
        chunks.append(cpio_entry("overlay.d/sbin/adbd_elish", 0o100755, f.read(), ino))
        ino += 1

    for fname in sorted(os.listdir(lib_dir)):
        if not fname.endswith(".so"):
            continue
        fpath = os.path.join(lib_dir, fname)
        with open(fpath, "rb") as f:
            chunks.append(cpio_entry(f"overlay.d/sbin/{fname}", 0o100644, f.read(), ino))
            ino += 1

    chunks.append(cpio_entry("TRAILER!!!", 0, b"", 0))
    return b"".join(chunks)


def pack_boot_v3_with_early_adb(
    base_boot: str,
    kernel_path: str,
    adbd_dir: str,
    keymint_bin: str,
    vendor_manifest_xml: str,
    graphics_dir: str,
    touch_ko: str,
    ashmem_ko: str,
    out_path: str,
) -> None:
    with open(base_boot, "rb") as f:
        base_hdr = f.read(PAGE_SIZE)
        magic, orig_ksize, orig_rsize, os_ver, hdr_sz = struct.unpack("<8sIIII", base_hdr[:24])
        if magic != BOOT_MAGIC:
            raise ValueError(f"无效 boot 镜像魔数: {magic!r}")
        orig_roff = PAGE_SIZE + align_up(orig_ksize, PAGE_SIZE)
        f.seek(orig_roff)
        orig_ramdisk = f.read(orig_rsize)

    with open(kernel_path, "rb") as f:
        kernel = f.read()

    overlay_gz = gzip.compress(
        build_overlay_cpio(adbd_dir, keymint_bin, vendor_manifest_xml, graphics_dir, touch_ko, ashmem_ko),
        compresslevel=6,
        mtime=0,
    )
    new_ramdisk = orig_ramdisk + overlay_gz

    hdr = bytearray(PAGE_SIZE)
    hdr[0:8] = BOOT_MAGIC
    struct.pack_into("<IIII", hdr, 8, len(kernel), len(new_ramdisk), os_ver, BOOT_V3_HEADER_SIZE)
    struct.pack_into("<I", hdr, 40, 3)
    hdr[44:1580] = base_hdr[44:1580]

    k_pad = b"\x00" * (align_up(len(kernel), PAGE_SIZE) - len(kernel))
    r_pad = b"\x00" * (align_up(len(new_ramdisk), PAGE_SIZE) - len(new_ramdisk))
    out_bytes = bytes(hdr) + kernel + k_pad + new_ramdisk + r_pad

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(out_bytes)
    print(
        f"[boot v3 + KeyMint/GK + Graphics + Touch + ADB] {out_path} ({len(out_bytes)} B) | "
        f"kernel={len(kernel)} B, ramdisk={len(new_ramdisk)} B (overlay_gz={len(overlay_gz)} B)"
    )


STOCK_419_INIT_RC = """service adbd /system/bin/true
    override
    disabled
    oneshot

on post-fs
    start elish419_adb

service elish419_adb /system/bin/sh /debug_ramdisk/elish419_adb.sh
    class main
    user root
    group root
    seclabel u:r:magisk:s0
    oneshot
"""

STOCK_419_ADB_SH = r"""#!/system/bin/sh
# 在原厂 4.19 正常模式（含锁屏未解锁状态）下保持 USB ConfigFS ADB 常驻在线
case "$(uname -r)" in
  4.19.*) ;;
  *) exit 0 ;;
esac

i=0
while [ $i -lt 10 ]; do
  [ -f /data/misc/adb/adb_keys ] && break
  sleep 1
  i=$((i + 1))
done

/debug_ramdisk/resetprop ro.adb.secure 0 2>/dev/null || true
/debug_ramdisk/resetprop ro.debuggable 1 2>/dev/null || true
/debug_ramdisk/resetprop service.adb.root 1 2>/dev/null || true
/debug_ramdisk/resetprop persist.sys.usb.config adb 2>/dev/null || true
/debug_ramdisk/resetprop sys.usb.config adb 2>/dev/null || true
/debug_ramdisk/resetprop sys.usb.state adb 2>/dev/null || true
setprop ctl.stop adbd 2>/dev/null || true

mkdir -p /config /dev/usb-ffs /dev/usb-ffs/adb
mount -t configfs none /config 2>/dev/null || true
G=/config/usb_gadget/g1

bind_419_adb() {
  mkdir -p "$G/strings/0x409" "$G/configs/b.1/strings/0x409" "$G/functions/ffs.adb" 2>/dev/null || true
  echo 0x18d1 > "$G/idVendor" 2>/dev/null || true
  echo 0x4ee7 > "$G/idProduct" 2>/dev/null || true
  echo 0x0200 > "$G/bcdUSB" 2>/dev/null || true
  dev_serial=$(sed -n 's/.*androidboot\.serialno=\([^ ]*\).*/\1/p' /proc/cmdline 2>/dev/null | head -n 1)
  [ -z "$dev_serial" ] && dev_serial=$(getprop ro.boot.serialno 2>/dev/null)
  [ -z "$dev_serial" ] && dev_serial="elish-618"
  echo "$dev_serial" > "$G/strings/0x409/serialnumber" 2>/dev/null || true
  echo "Xiaomi" > "$G/strings/0x409/manufacturer" 2>/dev/null || true
  echo "Pad5Pro-4.19-ADB" > "$G/strings/0x409/product" 2>/dev/null || true
  echo "adb" > "$G/configs/b.1/strings/0x409/configuration" 2>/dev/null || true
  echo "" > "$G/UDC" 2>/dev/null || true
  for entry in "$G/configs/b.1/"*; do
    [ -L "$entry" ] && rm -f "$entry" 2>/dev/null || true
  done
  ln -s "$G/functions/ffs.adb" "$G/configs/b.1/f1" 2>/dev/null || true
}

bind_419_adb
mount -t functionfs adb /dev/usb-ffs/adb -o uid=2000,gid=2000 2>/dev/null || true
unset LD_LIBRARY_PATH
/debug_ramdisk/adbd_elish --root_seclabel=u:r:magisk:s0 >/dev/kmsg 2>&1 &
ADBD_PID=$!

UDC=$(ls /sys/class/udc 2>/dev/null | head -n 1)
i=0
while [ $i -lt 50 ]; do
  if [ -e /dev/usb-ffs/adb/ep1 ] && [ -n "$UDC" ]; then
    echo "$UDC" > "$G/UDC" 2>/dev/null || true
    [ "$(cat "$G/UDC" 2>/dev/null)" = "$UDC" ] && break
  fi
  sleep 0.1
  i=$((i + 1))
done

while true; do
  sleep 2
  setprop ctl.stop adbd 2>/dev/null || true
  if ! kill -0 "$ADBD_PID" 2>/dev/null; then
    unset LD_LIBRARY_PATH
    /debug_ramdisk/adbd_elish --root_seclabel=u:r:magisk:s0 >/dev/kmsg 2>&1 &
    ADBD_PID=$!
    sleep 0.3
  fi
  cur=$(cat "$G/UDC" 2>/dev/null)
  if [ -z "$cur" ] || [ "$cur" = "none" ]; then
    bind_419_adb
    [ -n "$UDC" ] && [ -e /dev/usb-ffs/adb/ep1 ] && echo "$UDC" > "$G/UDC" 2>/dev/null || true
  fi
done
"""


def pack_stock_419_early_adb(base_boot: str, adbd_dir: str, out_path: str) -> None:
    """基于原机 4.19 boot_a.img 打包带锁屏持久 USB ADB 的正常模式镜像。"""
    with open(base_boot, "rb") as f:
        base_hdr = f.read(PAGE_SIZE)
        magic, orig_ksize, orig_rsize, os_ver, hdr_sz = struct.unpack("<8sIIII", base_hdr[:24])
        if magic != BOOT_MAGIC:
            raise ValueError(f"无效 boot 镜像魔数: {magic!r}")
        f.seek(PAGE_SIZE)
        orig_kernel = f.read(orig_ksize)
        orig_roff = PAGE_SIZE + align_up(orig_ksize, PAGE_SIZE)
        f.seek(orig_roff)
        orig_ramdisk = f.read(orig_rsize)

    chunks = []
    ino = 910001
    for d in ("overlay.d", "overlay.d/sbin"):
        chunks.append(cpio_entry(d, 0o040755, b"", ino))
        ino += 1
    chunks.append(cpio_entry("overlay.d/init.elish419adb.rc", 0o100644, STOCK_419_INIT_RC.encode("utf-8"), ino))
    ino += 1
    chunks.append(cpio_entry("overlay.d/sbin/elish419_adb.sh", 0o100755, STOCK_419_ADB_SH.encode("utf-8"), ino))
    ino += 1

    adbd_bin = os.path.join(adbd_dir, "bin", "adbd")
    lib_dir = os.path.join(adbd_dir, "lib64")
    with open(adbd_bin, "rb") as f:
        chunks.append(cpio_entry("overlay.d/sbin/adbd_elish", 0o100755, f.read(), ino))
        ino += 1
    for fname in sorted(os.listdir(lib_dir)):
        if fname.endswith(".so"):
            with open(os.path.join(lib_dir, fname), "rb") as f:
                chunks.append(cpio_entry(f"overlay.d/sbin/{fname}", 0o100644, f.read(), ino))
                ino += 1
    chunks.append(cpio_entry("TRAILER!!!", 0, b"", 0))

    overlay_gz = gzip.compress(b"".join(chunks), compresslevel=6, mtime=0)
    new_ramdisk = orig_ramdisk + overlay_gz

    hdr = bytearray(PAGE_SIZE)
    hdr[0:8] = BOOT_MAGIC
    struct.pack_into("<IIII", hdr, 8, len(orig_kernel), len(new_ramdisk), os_ver, BOOT_V3_HEADER_SIZE)
    struct.pack_into("<I", hdr, 40, 3)
    hdr[44:1580] = base_hdr[44:1580]

    k_pad = b"\x00" * (align_up(len(orig_kernel), PAGE_SIZE) - len(orig_kernel))
    r_pad = b"\x00" * (align_up(len(new_ramdisk), PAGE_SIZE) - len(new_ramdisk))
    out_bytes = bytes(hdr) + orig_kernel + k_pad + new_ramdisk + r_pad

    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with open(out_path, "wb") as f:
        f.write(out_bytes)
    print(f"[stock 4.19 + early USB ADB] {out_path} ({len(out_bytes)} B) | ramdisk={len(new_ramdisk)} B")


def resolve_default_base_boot() -> str:
    env_serial = os.environ.get("ANDROID_SERIAL", "").strip()
    if env_serial:
        cand = os.path.join("backups", env_serial, "boot_a.img")
        if os.path.isfile(cand):
            return cand
    if os.path.isdir("backups"):
        matches = [
            os.path.join("backups", d, "boot_a.img")
            for d in sorted(os.listdir("backups"))
            if os.path.isfile(os.path.join("backups", d, "boot_a.img"))
        ]
        if len(matches) == 1:
            return matches[0]
    raise RuntimeError("请通过 --base backups/<设备序列号>/boot_a.img 或 ANDROID_SERIAL 指定原机 boot_a.img 路径")


def main() -> int:
    p = argparse.ArgumentParser(description="打包带纯软 KeyMint V5、主线图形栈、NT36523 触控与持久 ADB 的 Linux 6.18.32 boot v3 镜像")
    p.add_argument("--base", default=None, help="原机 boot_a.img 路径（默认自动匹配 backups/<序列号>/boot_a.img）")
    p.add_argument("--kernel", default="dist/Image")
    p.add_argument("--adbd-dir", default="build/adbd-apex")
    p.add_argument("--keymint-bin", default="build/elish618_keymint")
    p.add_argument("--vendor-manifest", default="build/vendor-manifest-orig.xml")
    p.add_argument("--graphics-dir", default="build/graphics")
    p.add_argument("--touch-ko", default="dist/nt36523_ts.ko")
    p.add_argument("--ashmem-ko", default="dist/ashmem_linux.ko")
    p.add_argument("--out", default="dist/boot-6.18.32-elish-v3.img")
    p.add_argument(
        "--stock-419-adb-only",
        action="store_true",
        help="基于原厂 4.19 boot_a.img 仅注入持久早期 USB ADB（不改动任何 4.19 HAL/VINTF），使正常模式锁屏下也能识别 USB ADB",
    )
    args = p.parse_args()
    base_boot = args.base or resolve_default_base_boot()
    if args.stock_419_adb_only:
        pack_stock_419_early_adb(base_boot, args.adbd_dir, args.out)
        return 0
    pack_boot_v3_with_early_adb(
        base_boot,
        args.kernel,
        args.adbd_dir,
        args.keymint_bin,
        args.vendor_manifest,
        args.graphics_dir,
        args.touch_ko,
        args.ashmem_ko,
        args.out,
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
