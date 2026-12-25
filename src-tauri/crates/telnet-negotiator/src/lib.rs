const IAC: u8 = 255;
const DONT: u8 = 254;
const DO: u8 = 253;
const WONT: u8 = 252;
const WILL: u8 = 251;
const SB: u8 = 250;
const SE: u8 = 240;

#[derive(Default)]
pub struct TelnetNegotiator {
    in_subnegotiation: bool,
}

pub struct TelnetRead {
    pub output: Vec<u8>,
    pub replies: Vec<[u8; 3]>,
}

impl TelnetNegotiator {
    pub fn read(&mut self, chunk: &[u8]) -> TelnetRead {
        let mut output = Vec::new();
        let mut replies = Vec::new();
        let mut index = 0;

        while index < chunk.len() {
            let byte = chunk[index];

            if self.in_subnegotiation {
                if byte == IAC && chunk.get(index + 1) == Some(&SE) {
                    index += 1;
                    self.in_subnegotiation = false;
                }
                index += 1;
                continue;
            }

            if byte != IAC {
                output.push(byte);
                index += 1;
                continue;
            }

            index += 1;
            let Some(&command) = chunk.get(index) else {
                break;
            };
            index += 1;

            if command == IAC {
                output.push(IAC);
                continue;
            }

            if command == SB {
                self.in_subnegotiation = true;
                continue;
            }

            if matches!(command, WILL | WONT | DO | DONT) {
                let Some(&option) = chunk.get(index) else {
                    break;
                };
                index += 1;
                if command == WILL {
                    replies.push([IAC, DONT, option]);
                } else if command == DO {
                    replies.push([IAC, WONT, option]);
                }
            }
        }

        TelnetRead { output, replies }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn negotiation_and_subnegotiation_match_the_original_state_machine() {
        let mut negotiator = TelnetNegotiator::default();
        let first = negotiator.read(&[65, IAC, WILL, 1, 66, IAC, DO, 3]);
        assert_eq!(first.output, b"AB");
        assert_eq!(first.replies, vec![[IAC, DONT, 1], [IAC, WONT, 3]]);

        let second = negotiator.read(&[IAC, SB, 1, 2]);
        assert_eq!(second.output, b"");
        let third = negotiator.read(&[IAC, SE, 68]);
        assert_eq!(third.output, b"D");
    }

    #[test]
    fn split_commands_and_terminators_keep_the_original_boundaries() {
        let mut split_command = TelnetNegotiator::default();
        assert_eq!(split_command.read(&[IAC]).output, b"");
        assert_eq!(split_command.read(&[WILL, 1]).output, vec![WILL, 1]);
        assert!(split_command.read(&[]).replies.is_empty());

        let mut split_terminator = TelnetNegotiator::default();
        split_terminator.read(&[IAC, SB, 1, IAC]);
        assert_eq!(split_terminator.read(&[SE, 65]).output, b"");
        assert_eq!(split_terminator.read(&[66]).output, b"");
    }
}
