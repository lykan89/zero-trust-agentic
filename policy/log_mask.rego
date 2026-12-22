# What OPA leaves out of its decision log. The log keeps who asked, for which tool, the verdict and the rule. A
# tool's arguments (an email's recipient, subject and body, a program), the recipient in the taint labels and the
# sentence that repeats the recipient are erased: the app's traces leave them out too (fault F23).
package system.log

import rego.v1

mask contains "/input/args" if input.input.args

mask contains "/result/reason" if input.input.args

mask contains "/input/context/recipient" if input.input.context.recipient
