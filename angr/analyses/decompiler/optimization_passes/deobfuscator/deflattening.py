from typing import Tuple

from angr.ailment import AILBlockWalker, Statement, Block, BinaryOp, Const
from angr.ailment.expression import VirtualVariable, Phi, Expression
from angr.ailment.statement import ConditionalJump, Assignment
from angr.analyses.decompiler.optimization_passes.deobfuscator.cfg_transformation_mixin import CFGTransformationMixin
from angr.analyses.decompiler.optimization_passes.optimization_pass import OptimizationPass, OptimizationPassStage
from angr.code_location import CodeLocation


class Deflattening(OptimizationPass, CFGTransformationMixin):
    """
    Deobfuscate control flow flattening.
    """

    ARCHES = None
    PLATFORMS = None
    STAGE = OptimizationPassStage.AFTER_GLOBAL_SIMPLIFICATION
    NAME = "Deobfuscate control flow flattening."
    DESCRIPTION = __doc__.strip()

    def __init__(self, func, **kwargs):
        super().__init__(func, **kwargs)

        self._srda = self.project.analyses.SReachingDefinitions(self._func, func_graph=self._graph)
        CFGTransformationMixin.__init__(self, self._graph)

        self.analyze()

    def _check(self):
        return True, None

    def _find_main_dispatcher(self):
        main_dispatcher = None
        num_dispatcher_predecessors = 0
        for block in self._graph.nodes:
            num_predecessors = len(list(self._graph.predecessors(block)))
            if num_predecessors > num_dispatcher_predecessors:
                num_dispatcher_predecessors = num_predecessors
                main_dispatcher = block
        return main_dispatcher

    def _extract_switch_var(self, block: Block):
        if block.statements and isinstance(block.statements[-1], ConditionalJump):
            jump = block.statements[-1]

            class Walker(AILBlockWalker):
                def __init__(self):
                    super().__init__()
                    self.var = None

                def _handle_VirtualVariable(
                    self, expr_idx: int, expr: VirtualVariable, stmt_idx: int, stmt: Statement, block: Block | None
                ):
                    self.var = expr

            walker = Walker()
            walker.walk_expression(jump.condition)
            return walker.var
        return None

    def _find_real_target_and_switch_value(self, block: Block, switch_var: VirtualVariable):
        if block.statements and isinstance(block.statements[-1], ConditionalJump):
            jump = block.statements[-1]
            cond = jump.condition
            left, right = cond.operands
            if isinstance(cond, BinaryOp) and left.likes(switch_var) and isinstance(right, Const):
                if cond.op == "CmpEQ" and isinstance(jump.true_target, Const):
                    return (
                        self._blocks_by_addr_and_idx.get((jump.true_target.value, jump.true_target_idx), None),
                        right.value,
                    )
                elif cond.op == "CmpNE" and isinstance(jump.false_target, Const):
                    return (
                        self._blocks_by_addr_and_idx.get((jump.false_target.value, jump.false_target_idx), None),
                        right.value,
                    )
        return None, None

    def _get_vvar_def_and_value(self, vvar: VirtualVariable) -> Tuple[CodeLocation, Expression] | Tuple[None, None]:
        if not isinstance(vvar, VirtualVariable):
            return None, None
        if vvar.varid not in self._srda.model.all_vvar_definitions:
            return None, None
        codeloc = self._srda.model.all_vvar_definitions[vvar.varid]

        for block in self._srda.model.func_graph:
            if block.addr == codeloc.block_addr and block.idx == codeloc.block_idx:
                if codeloc.stmt_idx is not None and codeloc.stmt_idx < len(block.statements):
                    stmt = block.statements[codeloc.stmt_idx]
                    if isinstance(stmt, Assignment) and stmt.dst.likes(vvar):
                        return codeloc, stmt.src
                break
        return None, None

    def _get_terminal_vvar_defs_and_values(self, vvar, visited=None):
        if visited is None:
            visited = set()

        if vvar in visited:
            return set()
        visited.add(vvar)

        value = vvar
        while True:
            codeloc, value = self._get_vvar_def_and_value(value)
            if codeloc is None:
                break
            if isinstance(value, VirtualVariable):
                if value in visited:
                    break
                visited.add(value)
                continue
            elif isinstance(value, Phi):
                result = set()
                for _, phi_vvar in value.src_and_vvars:
                    if phi_vvar:
                        result |= self._get_terminal_vvar_defs_and_values(phi_vvar, visited)
                return result
            else:
                return {(codeloc, value)}

        return set()

    def _find_pre_dispatchers_and_switch_values(self, dispatcher: Block, switch_var: VirtualVariable):
        terminal_vvar_defs_and_values = self._get_terminal_vvar_defs_and_values(switch_var)
        return {(codeloc, value.value) for codeloc, value in terminal_vvar_defs_and_values if isinstance(value, Const)}

    def _analyze(self, cache=None):
        main_dispatcher = self._find_main_dispatcher()

        if main_dispatcher is not None:
            switch_var = self._extract_switch_var(main_dispatcher)
            if switch_var is not None:
                sub_dispatchers = set()
                for block in self._graph.nodes:
                    if block != main_dispatcher and switch_var.likes(self._extract_switch_var(block)):
                        sub_dispatchers.add(block)
                pre_dispatchers_and_switch_values = self._find_pre_dispatchers_and_switch_values(
                    main_dispatcher, switch_var
                )
                switch_value_to_real_block = dict()
                for block in sub_dispatchers:
                    real_block, switch_value = self._find_real_target_and_switch_value(block, switch_var)
                    if real_block is not None:
                        switch_value_to_real_block[switch_value] = real_block
                for pre_dispatcher_loc, switch_value in pre_dispatchers_and_switch_values:
                    if switch_value in switch_value_to_real_block:
                        pre_dispatcher = self._blocks_by_addr_and_idx[
                            (pre_dispatcher_loc.block_addr, pre_dispatcher_loc.block_idx)
                        ]
                        pre_dispatcher.statements.pop(pre_dispatcher_loc.stmt_idx)
                        real_block = switch_value_to_real_block[switch_value]
                        self.replace_jump_target(pre_dispatcher, None, None, real_block.addr, real_block.idx)
                changed = True
                while changed:
                    changed = False
                    blocks_to_remove = set()
                    for block in self._graph.nodes:
                        if self._graph.in_degree(block) == 0 and block.addr != self._func.addr:
                            blocks_to_remove.add(block)
                            print(block)
                    for block in blocks_to_remove:
                        changed = True
                        self.remove_block(block)
