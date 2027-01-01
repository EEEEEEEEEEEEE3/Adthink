// JNI surface for `com.adthink.engine.Engine` (Kotlin/Java side).
//
// All functions catch Rust panics via the jni crate's `with_env` guard.
// Engine errors throw `java.lang.Exception` with the error message.

use jni::errors::ThrowRuntimeExAndDefault;
use jni::objects::{JClass, JString};
use jni::strings::JNIString;
use jni::sys::{jboolean, jlong};
use jni::{jni_str, Env, EnvUnowned};

fn throw_exception(env: &mut Env<'_>, msg: &str) {
    if !env.exception_check() {
        let _ = env.throw_new(jni_str!("java/lang/Exception"), JNIString::new(msg));
    }
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_start<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    fd: jlong,
    mtu: jlong,
    dns_addr: JString<'caller>,
) {
    unowned_env
        .with_env(|env| -> jni::errors::Result<()> {
            if fd < 0 || fd > i32::MAX as jlong {
                throw_exception(env, &format!("adthink: invalid tun fd {fd}"));
                return Ok(());
            }
            let dns = dns_addr.try_to_string(env)?;
            let mtu = if mtu <= 0 { 1500 } else { mtu as usize };
            if let Err(e) = crate::tunnel::start(fd as i32, mtu, dns, false) {
                crate::diag::error("tunnel", &format!("Engine.start failed: {e}"));
                throw_exception(env, &e);
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_startFullTunnel<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    fd: jlong,
    mtu: jlong,
    dns_addr: JString<'caller>,
) {
    unowned_env
        .with_env(|env| -> jni::errors::Result<()> {
            if fd < 0 || fd > i32::MAX as jlong {
                throw_exception(env, &format!("adthink: invalid tun fd {fd}"));
                return Ok(());
            }
            let dns = dns_addr.try_to_string(env)?;
            let mtu = if mtu <= 0 { 1500 } else { mtu as usize };
            if let Err(e) = crate::tunnel::start(fd as i32, mtu, dns, true) {
                crate::diag::error("tunnel", &format!("Engine.startFullTunnel failed: {e}"));
                throw_exception(env, &e);
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_stop<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) {
    unowned_env
        .with_env(|_env| -> jni::errors::Result<()> {
            crate::tunnel::stop();
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_setUpstreams<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    urls_csv: JString<'caller>,
    mode: JString<'caller>,
    timeout_ms: jlong,
    prefer_ipv6: jboolean,
    insecure: jboolean,
) {
    unowned_env
        .with_env(|env| -> jni::errors::Result<()> {
            let urls = urls_csv.try_to_string(env)?;
            let mode = mode.try_to_string(env)?;
            if let Err(e) = crate::upstream::set_upstreams(
                &urls,
                &mode,
                timeout_ms,
                prefer_ipv6,
                insecure,
            ) {
                throw_exception(env, &e);
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_setQos<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    cache_enabled: jboolean,
    cache_entries: jlong,
    min_ttl_sec: jlong,
    max_ttl_sec: jlong,
    bootstrap_csv: JString<'caller>,
    stale_on_error: jboolean,
) {
    unowned_env
        .with_env(|env| -> jni::errors::Result<()> {
            let bootstrap = bootstrap_csv.try_to_string(env)?;
            let entries = if cache_entries > 0 {
                cache_entries as u64
            } else {
                0
            };
            let min_ttl = if min_ttl_sec > 0 { min_ttl_sec as u64 } else { 0 };
            let max_ttl = if max_ttl_sec > 0 { max_ttl_sec as u64 } else { 0 };
            if let Err(e) = crate::qos::set_qos(
                cache_enabled,
                entries,
                min_ttl,
                max_ttl,
                &bootstrap,
                stale_on_error,
            ) {
                throw_exception(env, &e);
            }
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_setRules<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    block_rules: JString<'caller>,
    allow_rules: JString<'caller>,
) -> jlong {
    unowned_env
        .with_env(|env| -> jni::errors::Result<jlong> {
            let block = block_rules.try_to_string(env).unwrap_or_default();
            let allow = allow_rules.try_to_string(env).unwrap_or_default();
            Ok(crate::rules::set_rules(&block, &allow) as jlong)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_statsJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JString<'caller>> {
            let out = crate::state::stats_json();
            JString::from_str(env, out)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_queryLogJson<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
    limit: jlong,
) -> JString<'caller> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JString<'caller>> {
            let limit = if limit <= 0 { 0 } else { limit as usize };
            let out = crate::state::query_log_json(limit);
            JString::from_str(env, out)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_clearQueryLog<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) {
    unowned_env
        .with_env(|_env| -> jni::errors::Result<()> {
            crate::state::clear_query_log();
            Ok(())
        })
        .resolve::<ThrowRuntimeExAndDefault>();
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_running<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> jboolean {
    unowned_env
        .with_env(|_env| -> jni::errors::Result<jboolean> {
            Ok(crate::tunnel::running())
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_version<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JString<'caller>> {
            JString::from_str(env, "Adthink Engine 1.0.0 (Rust)")
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}

/// Returns the recent native engine log lines (for Settings -> Error logs).
#[unsafe(no_mangle)]
pub extern "system" fn Java_com_adthink_engine_Engine_diagLog<'caller>(
    mut unowned_env: EnvUnowned<'caller>,
    _class: JClass<'caller>,
) -> JString<'caller> {
    unowned_env
        .with_env(|env| -> jni::errors::Result<JString<'caller>> {
            let out = crate::diag::text();
            JString::from_str(env, out)
        })
        .resolve::<ThrowRuntimeExAndDefault>()
}
