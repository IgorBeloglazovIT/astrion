






use std::sync::atomic::{AtomicBool, Ordering};

static KILL_SWITCH: AtomicBool = AtomicBool::new(false);


pub fn kill_switch_engage() {
    KILL_SWITCH.store(true, Ordering::SeqCst);
}


pub fn kill_switch_release() {
    KILL_SWITCH.store(false, Ordering::SeqCst);
}


pub fn kill_switch_is_engaged() -> bool {
    KILL_SWITCH.load(Ordering::SeqCst)
}


pub fn file_kill_switch_engaged(data_dir: Option<&std::path::Path>) -> bool {
    let Some(data_dir) = data_dir else {
        return false;
    };
    data_dir.join("kill-switch").exists()
}


pub fn active_action_allowed(data_dir: Option<&std::path::Path>) -> bool {
    !kill_switch_is_engaged() && !file_kill_switch_engaged(data_dir)
}

#[cfg(test)]
mod tests {
    use super::{
        active_action_allowed, kill_switch_engage, kill_switch_is_engaged, kill_switch_release,
    };

    #[test]
    fn kill_switch_toggles_and_blocks_active_actions() {
        kill_switch_release();
        assert!(!kill_switch_is_engaged());
        assert!(active_action_allowed(None));
        kill_switch_engage();
        assert!(kill_switch_is_engaged());
        assert!(!active_action_allowed(None));
        kill_switch_release();
        assert!(active_action_allowed(None));
    }

    #[test]
    fn file_kill_switch_is_detected() {
        let dir = std::env::temp_dir().join(format!("astrion-kill-switch-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        assert!(active_action_allowed(Some(&dir)));
        std::fs::write(dir.join("kill-switch"), b"stop").expect("write");
        assert!(!active_action_allowed(Some(&dir)));
        std::fs::remove_dir_all(&dir).expect("cleanup");
        assert!(active_action_allowed(Some(&dir)));
    }
}
