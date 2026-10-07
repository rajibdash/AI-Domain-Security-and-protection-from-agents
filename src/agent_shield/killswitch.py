"""L7: quarantine / kill switch."""


class KillSwitch:
    def __init__(self):
        self.quarantined: dict[str, str] = {}
        self.global_halt = False

    def quarantine(self, agent_id, reason):
        self.quarantined[agent_id] = reason

    def release(self, agent_id):
        self.quarantined.pop(agent_id, None)

    def halt_all(self):
        self.global_halt = True

    def resume_all(self):
        self.global_halt = False

    def is_blocked(self, agent_id):
        return self.global_halt or agent_id in self.quarantined
