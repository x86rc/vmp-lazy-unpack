pub mod trap_flag;

#[derive(Default)]
pub struct State {
    pub trap_flag: trap_flag::TrapFlag,
}
