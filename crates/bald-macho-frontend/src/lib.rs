use bald_error_core::ErrorKind;
use bald_input_format::InputFormat;
use bald_native_types::{CliFailure, Completion, Invocation, LinkRequest, NativeBackend};
use bald_pool as pool;

pub fn link(argv: &[&str], invocation: Invocation) -> Result<Completion, CliFailure> {
    bald_native_runtime::link(argv, invocation, Some(InputFormat::Macho), &Backend)
}

pub struct Backend;

impl NativeBackend for Backend {
    fn link<'arg: 'link, 'link>(
        &self,
        par: &bald_par::Par,
        request: LinkRequest<'arg, 'link, '_>,
    ) -> bald_error_core::Result<()> {
        let LinkRequest {
            input_context, diagnostics, output_transaction, args, timer, execution, cache_commit, ..
        } = request;
        let undefined = string_roots(&args.elf.dynamic.undefined)?;
        // ld64 looks for each search directory under every -syslibroot and
        // then as given, and warns about one it finds nowhere. It never warns
        // about /usr/local/lib, which clang passes to every link.
        let lists = [("-L", &args.common.lib_dirs), ("-F", &args.macho.framework_dirs)];
        for (option, dir) in lists.into_iter().flat_map(|(option, dirs)| dirs.iter().map(move |dir| (option, dir))) {
            let relative = dir.strip_prefix("/").unwrap_or(dir);
            let found = dir.is_dir() || args.macho.syslibroot.iter().any(|root| root.join(relative).is_dir());
            if !found && !(option == "-L" && dir == std::path::Path::new("/usr/local/lib")) {
                diagnostics.warn(format_args!("directory not found for option {option}{}", dir.display()));
            }
        }
        let request = bald_macho_driver::LinkRequest {
            load: bald_macho_load_types::LoadRequest {
                common: args.common,
                // Static startup bypasses dyld; dynamic images enter `_main`.
                entry: if args.common.entry.explicit() { args.common.entry.text() } else { "" },
                options: args.macho,
                undefined: &undefined,
                incremental: args.elf.linking.incremental,
                incremental_requested: args.elf.linking.incremental_requested,
                // Both dylib passes share the stubs either one locates.
                reexports: &Default::default(),
                // ld64.lld ignores an empty name.
                print_symbol_order: (args.elf.diagnostics.print_symbol_order.as_deref())
                    .filter(|path| !path.as_os_str().is_empty()),
            },
            output_transaction,
            force_common: args.elf.linking.force_common || args.macho.define_commons,
            widen_pool: pool::allows_automatic_route(execution.runtime.workers, args.common.threads),
        };
        let run = |par: &bald_par::Par| {
            bald_macho_driver::link(par, input_context, cache_commit, diagnostics, request, timer)
        };
        if execution.defer_pool {
            let one_shot = input_context.storage().is_one_shot();
            let workers = execution.runtime.workers;
            let initial = if one_shot && pool::threads(workers, args.common.threads) == 1 {
                pool::build_for_link(rayon::ThreadPoolBuilder::new().num_threads(1), true, None)
            } else if pool::allows_automatic_route(workers, args.common.threads) {
                // Size the pool to the inputs, as for ELF. On a 96-CPU Linux
                // host a 1 MB link with 48 workers spent 0.3 s of CPU for
                // 11 ms; with 4, 16 ms of CPU for 6.5 ms. A 4+6-core M4 picks
                // the same 4 performance cores either way.
                let estimate = bald_elf_estimate::input_bytes_estimate(&args.common.inputs);
                let builder = pool::sized_builder(
                    workers,
                    args.common.threads,
                    args.common.inputs.len(),
                    estimate.bytes,
                    estimate.two_direct_files,
                    estimate.small_dynamic_link,
                );
                pool::build_for_link(builder, one_shot, estimate.bytes)
            } else {
                pool::build(workers, args.common.threads)
            };
            pool::install_one_shot(
                initial.map_err(|error| bald_error::categorize(ErrorKind::Environment, error))?,
                one_shot,
                run,
            )
        } else {
            run(par)
        }
    }
}

// Mach-O's driver and retained-state contract still use UTF-8 option names.
#[inline]
fn string_roots(names: &[bald_script_name::Name]) -> bald_error_core::Result<Vec<String>> {
    if names.is_empty() {
        return Ok(Vec::new());
    }
    convert_roots(names)
}
#[cold]
#[inline(never)]
fn convert_roots(names: &[bald_script_name::Name]) -> bald_error_core::Result<Vec<String>> {
    names
        .iter()
        .map(|name| {
            std::str::from_utf8(name.as_bytes()).map(str::to_owned).map_err(|_| {
                bald_error::message(
                    ErrorKind::UnsupportedFeature,
                    "non-UTF-8 undefined symbol root is unsupported in Mach-O",
                )
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::string_roots;
    #[test]
    fn native_root_adapter_preserves_utf8_and_rejects_byte_loss() {
        assert!(string_roots(&[]).unwrap().is_empty());
        assert_eq!(string_roots(&["_main".into(), "_λ".into()]).unwrap(), ["_main", "_λ"]);
        assert!(string_roots(&[b"_root\xff".as_slice().into()]).is_err());
    }
}
