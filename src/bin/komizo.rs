mod packet;

fn main() {
    let arguments = std::env::args_os().skip(1).collect::<Vec<_>>();
    if arguments.first().is_some_and(|arg| arg == "packet") {
        if let Err(error) = packet::run(&arguments[1..]) {
            eprintln!("komizo: {error}");
            std::process::exit(1);
        }
        return;
    }
    let args: Vec<_> = std::env::args().skip(1).collect();
    if args.is_empty() || args == ["--help"] || args == ["-h"] {
        print!("{}", komizo::deployment::operator::USAGE);
        return;
    }
    if let Err(error) = komizo::deployment::operator::run(&args, &mut std::io::stdout()) {
        eprintln!("komizo: {error}");
        std::process::exit(1);
    }
}
