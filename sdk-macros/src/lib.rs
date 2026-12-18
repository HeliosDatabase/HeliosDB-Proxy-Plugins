//! Procedural macros for HeliosProxy WASM plugins.
//!
//! Provides [`#[plugin_hook]`](plugin_hook) to replace raw
//! `#[no_mangle] pub extern "C" fn <hook>(ptr: i32, len: i32) -> i64`
//! ABI pointer/length marshalling with typed Rust signatures.

use proc_macro::TokenStream;
use quote::{format_ident, quote};
use syn::{parse_macro_input, FnArg, ItemFn, LitStr, PatType, ReturnType, Type};

/// Attribute macro generating a HeliosProxy WASM ABI export for a typed hook function.
///
/// Usage:
/// ```rust,ignore
/// #[plugin_hook]
/// pub fn pre_query(ctx: QueryContext) -> PreQueryResult {
///     PreQueryResult::Continue
/// }
/// ```
///
/// Optionally pass a hook export name: `#[plugin_hook(rewrite)]` or `#[plugin_hook("rewrite")]`.
#[proc_macro_attribute]
pub fn plugin_hook(attr: TokenStream, item: TokenStream) -> TokenStream {
    let func = parse_macro_input!(item as ItemFn);
    let fn_ident = &func.sig.ident;

    let export_name = if attr.is_empty() {
        fn_ident.clone()
    } else if let Ok(ident) = syn::parse::<syn::Ident>(attr.clone()) {
        ident
    } else if let Ok(lit) = syn::parse::<LitStr>(attr) {
        format_ident!("{}", lit.value())
    } else {
        return syn::Error::new_spanned(
            &func.sig,
            "expected #[plugin_hook] or #[plugin_hook(hook_name)]",
        )
        .to_compile_error()
        .into();
    };

    if func.sig.inputs.len() != 1 {
        return syn::Error::new_spanned(
            &func.sig.inputs,
            "#[plugin_hook] function must take exactly one parameter (e.g. QueryContext)",
        )
        .to_compile_error()
        .into();
    }

    let param = match func.sig.inputs.first() {
        Some(FnArg::Typed(PatType { ty, .. })) => ty,
        _ => {
            return syn::Error::new_spanned(
                &func.sig.inputs,
                "#[plugin_hook] cannot be applied to methods taking self",
            )
            .to_compile_error()
            .into();
        }
    };

    let (deser_ty, call_expr) = match &**param {
        Type::Reference(r) => {
            let inner = &r.elem;
            (quote!(#inner), quote!(super::#fn_ident(&input)))
        }
        other => (quote!(#other), quote!(super::#fn_ident(input))),
    };

    let mod_ident = format_ident!("__helios_hook_export_{}", export_name);

    let is_unit_return = match &func.sig.output {
        ReturnType::Default => true,
        ReturnType::Type(_, ty) => matches!(&**ty, Type::Tuple(t) if t.elems.is_empty()),
    };

    let body = if is_unit_return {
        quote! {
            #[no_mangle]
            pub extern "C" fn #export_name(ptr: i32, len: i32) {
                let bytes = unsafe { ::helios_plugin_sdk::abi::read_args(ptr, len) };
                if let Ok(input) = ::helios_plugin_sdk::serde_json::from_slice::<#deser_ty>(bytes) {
                    #call_expr;
                }
            }
        }
    } else {
        quote! {
            #[no_mangle]
            pub extern "C" fn #export_name(ptr: i32, len: i32) -> i64 {
                let bytes = unsafe { ::helios_plugin_sdk::abi::read_args(ptr, len) };
                let input: #deser_ty = match ::helios_plugin_sdk::serde_json::from_slice(bytes) {
                    Ok(v) => v,
                    Err(_) => return 0,
                };
                let out = #call_expr;
                ::helios_plugin_sdk::write_json_result(&out)
            }
        }
    };

    let expanded = quote! {
        #func

        #[doc(hidden)]
        pub mod #mod_ident {
            use super::*;
            #body
        }
    };

    expanded.into()
}
