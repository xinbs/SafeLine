package api

import (
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"slices"
	"strconv"
	"strings"

	"github.com/gin-gonic/gin"
	"gorm.io/gorm"

	"chaitin.cn/patronus/safeline-2/management/webserver/api/response"
	"chaitin.cn/patronus/safeline-2/management/webserver/model"
	"chaitin.cn/patronus/safeline-2/management/webserver/pkg/database"
	"chaitin.cn/patronus/safeline-2/management/webserver/pkg/fvm"
)

type ipGroupRequest struct {
	ID      uint     `json:"id"`
	Comment string   `json:"comment"`
	Entries []string `json:"entries"`
}

type ipGroupSummary struct {
	ID          uint   `json:"id"`
	Comment     string `json:"comment"`
	Builtin     bool   `json:"builtin"`
	Editable    bool   `json:"editable"`
	MemberCount *int   `json:"member_count"`
}

var (
	errReadOnlyIPGroup = errors.New("Built-in or externally managed IP groups are read-only")
	errReferencedGroup = errors.New("This IP group is referenced by a rule. Remove the reference before deleting it")
	errIPGroupRollback = errors.New("Policy publish failed and reapplying the previous detector policy also failed")
)

func summarizeIPGroup(group model.IPGroup) ipGroupSummary {
	item := ipGroupSummary{
		ID: group.ID, Comment: group.Comment, Builtin: group.Builtin,
		Editable: !group.Builtin && strings.TrimSpace(group.Reference) == "",
	}
	if addresses, err := group.Addresses(); err == nil {
		count := len(addresses)
		item.MemberCount = &count
	}
	return item
}

func GetIPGroups(c *gin.Context) {
	var page pageRequest
	if err := c.ShouldBindQuery(&page); err != nil {
		ipGroupError(c, http.StatusBadRequest, "Invalid page or page size")
		return
	}
	db := database.GetDB()
	var groups []model.IPGroup
	if err := db.Order("id ASC").Limit(page.PageSize).Offset(page.PageSize * (page.Page - 1)).Find(&groups).Error; err != nil {
		handleIPGroupError(c, err)
		return
	}
	var total int64
	if err := db.Model(&model.IPGroup{}).Count(&total).Error; err != nil {
		handleIPGroupError(c, err)
		return
	}
	result := make([]ipGroupSummary, 0, len(groups))
	for _, group := range groups {
		result = append(result, summarizeIPGroup(group))
	}
	c.Header("Cache-Control", "no-store")
	response.Success(c, gin.H{"data": result, "total": total})
}

func GetIPGroup(c *gin.Context) {
	id, err := model.ParseIPGroupID(c.Param("id"))
	if err != nil {
		ipGroupError(c, http.StatusBadRequest, err.Error())
		return
	}
	var group model.IPGroup
	if err := database.GetDB().First(&group, id).Error; err != nil {
		handleIPGroupError(c, err)
		return
	}
	raw := strings.TrimSpace(group.IPText)
	if raw == "" {
		raw = string(group.IPs)
	}
	var entries []string
	if raw != "" {
		if err := json.Unmarshal([]byte(raw), &entries); err != nil {
			handleIPGroupError(c, err)
			return
		}
	}
	c.Header("Cache-Control", "no-store")
	response.Success(c, struct {
		ipGroupSummary
		Entries []string `json:"entries"`
	}{summarizeIPGroup(group), entries})
}

func PostIPGroup(c *gin.Context) {
	var input ipGroupRequest
	if err := c.ShouldBindJSON(&input); err != nil || input.ID != 0 {
		ipGroupError(c, http.StatusBadRequest, "Expected an IP group comment and entries without an ID")
		return
	}
	group, _, err := newIPGroup(input)
	if err != nil {
		ipGroupError(c, http.StatusBadRequest, err.Error())
		return
	}
	// A new ID cannot affect any published rule. Rule compilation rejects
	// references to groups that do not yet exist.
	if err := database.GetDB().Create(&group).Error; err != nil {
		handleIPGroupError(c, err)
		return
	}
	response.Success(c, summarizeIPGroup(group))
}

func PutIPGroup(c *gin.Context) {
	var input ipGroupRequest
	if err := c.ShouldBindJSON(&input); err != nil || input.ID == 0 {
		ipGroupError(c, http.StatusBadRequest, "Expected an IP group ID, comment and entries")
		return
	}
	replacement, addresses, err := newIPGroup(input)
	if err != nil {
		ipGroupError(c, http.StatusBadRequest, err.Error())
		return
	}

	db := database.GetDB().DB
	publishAttempted := false
	err = db.Transaction(func(tx *gorm.DB) error {
		if err := lockPolicyRules(tx); err != nil {
			return err
		}
		group, err := mutableIPGroup(tx, input.ID)
		if err != nil {
			return err
		}
		previous, err := group.Addresses()
		changed := err != nil || !slices.Equal(previous, addresses)
		group.Comment = replacement.Comment
		group.IPText = replacement.IPText
		group.IPs = replacement.IPs
		if err := tx.Save(&group).Error; err != nil {
			return err
		}
		if !changed {
			return nil
		}
		referenced, err := ipGroupReferenced(tx, input.ID, true)
		if err != nil || !referenced {
			return err
		}
		publishAttempted = true
		if err := fvm.PushFSL(tx); err != nil {
			return errRulesCompile
		}
		return nil
	})
	if err != nil {
		// PushFSL stages restart bytecode before posting it to the detector.
		// Regenerate committed policy after any failed update, including a
		// failure to commit after the detector already accepted the update.
		if publishAttempted {
			restoreErr := db.Transaction(func(tx *gorm.DB) error {
				if err := lockPolicyRules(tx); err != nil {
					return err
				}
				return fvm.PushFSL(tx)
			})
			if restoreErr != nil {
				logger.Error(restoreErr)
				err = errIPGroupRollback
			}
		}
		handleIPGroupError(c, err)
		return
	}
	response.Success(c, nil)
}

func DeleteIPGroup(c *gin.Context) {
	var input struct {
		ID uint `json:"id"`
	}
	if err := c.ShouldBindJSON(&input); err != nil || input.ID == 0 {
		ipGroupError(c, http.StatusBadRequest, "Expected an IP group ID")
		return
	}
	err := database.GetDB().Transaction(func(tx *gorm.DB) error {
		if err := lockPolicyRules(tx); err != nil {
			return err
		}
		group, err := mutableIPGroup(tx, input.ID)
		if err != nil {
			return err
		}
		referenced, err := ipGroupReferenced(tx, input.ID, false)
		if err != nil {
			return err
		}
		if referenced {
			return errReferencedGroup
		}
		return tx.Delete(&group).Error
	})
	if err != nil {
		handleIPGroupError(c, err)
		return
	}
	response.Success(c, nil)
}

func newIPGroup(input ipGroupRequest) (model.IPGroup, []string, error) {
	comment := strings.TrimSpace(input.Comment)
	if comment == "" {
		return model.IPGroup{}, nil, fmt.Errorf("An IP group name is required")
	}
	if input.Entries == nil {
		return model.IPGroup{}, nil, fmt.Errorf("An IP group member list is required")
	}
	raw, err := json.Marshal(input.Entries)
	if err != nil {
		return model.IPGroup{}, nil, err
	}
	group := model.IPGroup{Base: model.Base{ID: input.ID}, Comment: comment, IPText: string(raw)}
	addresses, err := group.Addresses()
	if err != nil {
		return model.IPGroup{}, nil, err
	}
	if len(addresses) == 0 {
		return model.IPGroup{}, nil, fmt.Errorf("Enter at least one IP address or CIDR")
	}
	group.IPs, err = json.Marshal(addresses)
	return group, addresses, err
}

func lockPolicyRules(tx *gorm.DB) error {
	// Rule writers take a PostgreSQL write lock on this table before they
	// compile and publish. Hold a conflicting lock while checking references
	// and publishing so no writer can race a group deletion or update.
	return tx.Exec("LOCK TABLE mgt_policy_rule IN SHARE ROW EXCLUSIVE MODE").Error
}

func mutableIPGroup(tx *gorm.DB, id uint) (model.IPGroup, error) {
	var group model.IPGroup
	if err := tx.First(&group, id).Error; err != nil {
		return group, err
	}
	if group.Builtin || strings.TrimSpace(group.Reference) != "" {
		return group, errReadOnlyIPGroup
	}
	return group, nil
}

func ipGroupReferenced(tx *gorm.DB, id uint, enabledOnly bool) (bool, error) {
	query := tx.Model(&model.PolicyRule{}).Select("pattern")
	if enabledOnly {
		query = query.Where("is_enabled = ?", true)
	}
	var rules []model.PolicyRule
	if err := query.Find(&rules).Error; err != nil {
		return false, err
	}
	value := strconv.FormatUint(uint64(id), 10)
	for _, rule := range rules {
		var patterns []model.PolicyRulePattern
		if err := json.Unmarshal(rule.Pattern, &patterns); err != nil {
			return false, err
		}
		for _, pattern := range patterns {
			if pattern.K == model.KeySrcIP && pattern.Op == model.OpIn && pattern.V == value {
				return true, nil
			}
		}
	}
	return false, nil
}

func handleIPGroupError(c *gin.Context, err error) {
	switch {
	case errors.Is(err, gorm.ErrRecordNotFound):
		ipGroupError(c, http.StatusNotFound, "IP group not found")
	case errors.Is(err, errReadOnlyIPGroup):
		ipGroupError(c, http.StatusForbidden, err.Error())
	case errors.Is(err, errReferencedGroup):
		ipGroupError(c, http.StatusConflict, err.Error())
	case errors.Is(err, errRulesCompile), errors.Is(err, errIPGroupRollback):
		ipGroupError(c, http.StatusInternalServerError, err.Error())
	default:
		logger.Error(err)
		response.Error(c, response.ErrorInternal, http.StatusInternalServerError)
	}
}

func ipGroupError(c *gin.Context, status int, message string) {
	response.Error(c, response.JSONBody{Err: response.ErrInternalError, Msg: message}, status)
}
